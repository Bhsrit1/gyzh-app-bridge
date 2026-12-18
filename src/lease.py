"""
Global Exclusive InputLease for Write Sequences.
Read-only queries execute concurrently without acquiring a lease; any UI write operation,
app_batch, or recipe holds the single physical-input lease so concurrent requests never interleave
clicks, keystrokes, or window focus.
"""
from contextlib import contextmanager
import threading
import time
import uuid


class InputLeaseError(RuntimeError):
    pass


class InputLeaseManager:
    def __init__(self, default_wait_sec: float = 10.0):
        self.default_wait_sec = default_wait_sec
        self._cond = threading.Condition()
        self._holder = None  # {"lease_id", "owner", "acquired_at", "ttl"}

    def _is_expired_locked(self) -> bool:
        if self._holder is None:
            return True
        return (time.time() - self._holder["acquired_at"]) > self._holder["ttl"]

    def acquire(self, owner: str = "write", wait_sec: float = None, ttl_sec: float = 60.0) -> dict:
        wait = self.default_wait_sec if wait_sec is None else float(wait_sec)
        deadline = time.time() + max(0.0, wait)
        t0 = time.time()
        with self._cond:
            while self._holder is not None and not self._is_expired_locked():
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise InputLeaseError(
                        f"BUSY: input lease currently held by '{self._holder['owner']}' "
                        f"for {time.time() - self._holder['acquired_at']:.1f}s"
                    )
                self._cond.wait(timeout=min(remaining, 0.2))
            lease_id = uuid.uuid4().hex[:12]
            self._holder = {
                "lease_id": lease_id,
                "owner": owner,
                "acquired_at": time.time(),
                "ttl": float(ttl_sec),
                "queue_ms": round((time.time() - t0) * 1000.0, 1),
            }
            return dict(self._holder)

    def release(self, lease_id: str):
        with self._cond:
            if self._holder is not None and self._holder["lease_id"] == lease_id:
                self._holder = None
                self._cond.notify_all()

    @contextmanager
    def hold(self, owner: str = "write", wait_sec: float = None, ttl_sec: float = 60.0):
        lease = self.acquire(owner=owner, wait_sec=wait_sec, ttl_sec=ttl_sec)
        try:
            yield lease
        finally:
            self.release(lease["lease_id"])

    def status(self) -> dict:
        with self._cond:
            if self._holder is None or self._is_expired_locked():
                return {"busy": False, "holder": None}
            return {
                "busy": True,
                "owner": self._holder["owner"],
                "held_sec": round(time.time() - self._holder["acquired_at"], 2),
            }
