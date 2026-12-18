"""
Cross-Process & Multi-Thread Exclusive InputLease with Renewal Support (v3.3.0).
Combines an in-process Condition lock with an OS-level `fcntl.flock` lock file so
multiple MCP host processes and concurrent threads never interleave physical mouse,
keyboard, or window-focus writes. Long batches call `renew(lease_id)` between steps
to prevent TTL expiration mid-sequence.
"""
from contextlib import contextmanager
import errno
import fcntl
import os
import threading
import time
import uuid


class InputLeaseError(RuntimeError):
    pass


class InputLeaseManager:
    def __init__(self, default_wait_sec: float = 10.0, lock_path: str = None):
        self.default_wait_sec = default_wait_sec
        self.lock_path = lock_path
        self._cond = threading.Condition()
        self._holder = None  # {"lease_id", "owner", "acquired_at", "renewed_at", "ttl", "_fd"}

    def _is_expired_locked(self) -> bool:
        if self._holder is None:
            return True
        return (time.time() - self._holder["renewed_at"]) > self._holder["ttl"]

    def _release_fd(self, fd):
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(fd)
            except Exception:
                pass

    def _acquire_file_lock(self, deadline: float):
        if not self.lock_path:
            return None
        parent = os.path.dirname(self.lock_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fd
                except OSError as e:
                    if e.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                        raise
                    if time.time() >= deadline:
                        raise InputLeaseError(f"BUSY: cross-process input lease lock held on {self.lock_path}")
                    time.sleep(0.02)
        except Exception:
            try:
                os.close(fd)
            except Exception:
                pass
            raise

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
                self._cond.wait(timeout=min(remaining, 0.1))

            # Clean up expired holder's flock if any
            if self._holder is not None:
                self._release_fd(self._holder.get("_fd"))
                self._holder = None

            fd = self._acquire_file_lock(deadline)
            now = time.time()
            lease_id = uuid.uuid4().hex[:12]
            self._holder = {
                "lease_id": lease_id,
                "owner": owner,
                "acquired_at": now,
                "renewed_at": now,
                "ttl": float(ttl_sec),
                "queue_ms": round((now - t0) * 1000.0, 1),
                "_fd": fd,
            }
            return {k: v for k, v in self._holder.items() if not k.startswith("_")}

    def renew(self, lease_id: str, ttl_sec: float = None) -> bool:
        with self._cond:
            if self._holder is not None and self._holder["lease_id"] == lease_id:
                self._holder["renewed_at"] = time.time()
                if ttl_sec is not None:
                    self._holder["ttl"] = float(ttl_sec)
                return True
            return False

    def release(self, lease_id: str):
        with self._cond:
            if self._holder is not None and self._holder["lease_id"] == lease_id:
                self._release_fd(self._holder.get("_fd"))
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
                return {"busy": False, "holder": None, "cross_process_lock": bool(self.lock_path)}
            return {
                "busy": True,
                "owner": self._holder["owner"],
                "held_sec": round(time.time() - self._holder["acquired_at"], 2),
                "ttl_remaining_sec": round(max(0.0, self._holder["ttl"] - (time.time() - self._holder["renewed_at"])), 2),
                "cross_process_lock": bool(self.lock_path),
            }
