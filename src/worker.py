"""
Thread-Safe Persistent Native Swift Worker (v3.3.0).
Hardening upgrades:
  - Generation-scoped `_pending` map keyed by `(gen, rid)` so an old worker EOF
    never wakes or clears waiters belonging to a freshly spawned worker generation.
  - Non-idempotent write commands are NEVER retried on timeout/EOF; instead they
    restart the worker and return `code: "UNKNOWN_OUTCOME"` to prevent duplicate clicks/typing.
"""
import atexit
from collections import deque
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import queue
import subprocess
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_BIN = os.path.join(ROOT_DIR, "native", "gyzh-mac-core")
LOGS_DIR = os.path.join(ROOT_DIR, "logs")
os.makedirs(LOGS_DIR, exist_ok=True)

IDEMPOTENT_READ_CMDS = frozenset({
    "ping",
    "permissions",
    "frontmost",
    "list-apps",
    "probe",
    "ax-tree",
    "ax-find",
    "ocr",
    "capture",
    "find-image",
    "policy-sync",
})

logger = logging.getLogger("gyzh-app-bridge")
if not logger.handlers:
    logger.setLevel(logging.INFO)
    _handler = RotatingFileHandler(
        os.path.join(LOGS_DIR, "bridge.log"),
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(_handler)


class CoreWorker:
    """Persistent NDJSON worker with generation-isolated pending queues, safe retry semantics & crash recovery."""

    def __init__(self, core_bin: str = CORE_BIN, policy_provider=None):
        self.core_bin = core_bin
        self._policy_provider = policy_provider
        self._lifecycle_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending = {}  # (gen, rid) -> queue.Queue(1)
        self._gen = 0
        self._ready_queue = queue.Queue(maxsize=4)
        self._stderr_ring = deque(maxlen=50)
        self._latencies = deque(maxlen=200)
        self._proc = None
        self._req_seq = 0
        self._ready_info = {}
        atexit.register(self.stop)

    def _stdout_reader(self, proc, gen: int):
        try:
            for raw in proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                if msg.get("ready") and "id" not in msg:
                    try:
                        self._ready_queue.put_nowait((gen, msg))
                    except queue.Full:
                        pass
                    continue
                rid = msg.get("id")
                with self._pending_lock:
                    q = self._pending.pop((gen, rid), None)
                if q is not None:
                    q.put(msg)
        except Exception as e:
            self._stderr_ring.append(f"[stdout_reader gen={gen}] {e}")
        finally:
            # Only wake waiters belonging to THIS worker generation
            waiters = []
            with self._pending_lock:
                stale_keys = [k for k in self._pending if k[0] == gen]
                for k in stale_keys:
                    waiters.append(self._pending.pop(k))
            for q in waiters:
                q.put({"ok": False, "error": "Native worker exited unexpectedly", "_eof": True})

    def _stderr_reader(self, proc):
        try:
            for raw in proc.stderr:
                line = raw.strip()
                if line:
                    self._stderr_ring.append(line)
                    logger.debug("worker stderr: %s", line)
        except Exception:
            pass

    def _start_locked(self):
        self._stop_locked()
        while not self._ready_queue.empty():
            try:
                self._ready_queue.get_nowait()
            except queue.Empty:
                break

        self._gen += 1
        gen = self._gen
        proc = subprocess.Popen(
            [self.core_bin, "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._proc = proc
        threading.Thread(target=self._stdout_reader, args=(proc, gen), daemon=True).start()
        threading.Thread(target=self._stderr_reader, args=(proc,), daemon=True).start()

        deadline = time.time() + 4.0
        ready_msg = None
        while time.time() < deadline:
            try:
                r_gen, msg = self._ready_queue.get(timeout=max(0.05, deadline - time.time()))
                if r_gen == gen:
                    ready_msg = msg
                    break
            except queue.Empty:
                break

        if ready_msg is None:
            self._stop_locked()
            raise RuntimeError("gyzh-mac-core serve failed to emit ready banner")

        self._ready_info = ready_msg
        logger.info("CoreWorker started gen=%d pid=%s info=%s", gen, proc.pid, self._ready_info)
        if callable(self._policy_provider):
            try:
                pol = self._policy_provider()
                self._send_once_unlocked("policy-sync", pol, timeout=3.0)
            except Exception as e:
                self._stderr_ring.append(f"[policy-sync] {e}")

    def _stop_locked(self):
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    try:
                        proc.stdin.write('{"id":0,"cmd":"shutdown","params":{}}\n')
                        proc.stdin.flush()
                    except Exception:
                        pass
                    proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass

    def ensure_started(self):
        with self._lifecycle_lock:
            if self._proc is None or self._proc.poll() is not None:
                self._start_locked()

    def stop(self):
        with self._lifecycle_lock:
            self._stop_locked()

    def sync_policy(self, policy_payload: dict):
        return self.call("policy-sync", policy_payload, timeout=3.0)

    def _send_once_unlocked(self, cmd: str, params: dict, timeout: float) -> dict:
        proc = self._proc
        gen = self._gen
        if proc is None or proc.poll() is not None:
            return {"ok": False, "error": "Worker not running", "_eof": True}
        q = queue.Queue(maxsize=1)
        with self._write_lock:
            self._req_seq += 1
            rid = self._req_seq
            with self._pending_lock:
                self._pending[(gen, rid)] = q
            try:
                payload = json.dumps({"id": rid, "cmd": cmd, "params": params}, ensure_ascii=False)
                proc.stdin.write(payload + "\n")
                proc.stdin.flush()
            except Exception as e:
                with self._pending_lock:
                    self._pending.pop((gen, rid), None)
                return {"ok": False, "error": str(e), "_eof": True}

        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop((gen, rid), None)
            return {"ok": False, "error": f"Native worker timed out after {timeout}s on {cmd}", "_timeout": True}

    def call(self, cmd: str, params: dict = None, timeout: float = 25.0) -> dict:
        params = params or {}
        t0 = time.time()
        can_retry = cmd in IDEMPOTENT_READ_CMDS
        max_attempts = 2 if can_retry else 1

        for attempt in range(max_attempts):
            with self._lifecycle_lock:
                if self._proc is None or self._proc.poll() is not None:
                    try:
                        self._start_locked()
                    except Exception as e:
                        if attempt + 1 >= max_attempts:
                            return {"ok": False, "error": str(e)}
                        continue
            res = self._send_once_unlocked(cmd, params, timeout=timeout)
            if res.get("_eof") or res.get("_timeout"):
                reason = "timeout" if res.get("_timeout") else "eof"
                logger.warning("CoreWorker %s on cmd=%s (attempt %d, retryable=%s), restarting", reason, cmd, attempt + 1, can_retry)
                with self._lifecycle_lock:
                    self._stop_locked()
                if attempt + 1 < max_attempts:
                    continue
                res.pop("_eof", None)
                res.pop("_timeout", None)
                if not can_retry:
                    res["code"] = "UNKNOWN_OUTCOME"
                    res["error"] = (
                        f"Non-idempotent command '{cmd}' did not receive acknowledgement ({reason}); "
                        "not retried to avoid duplicate side effects"
                    )
                return res
            dt_ms = (time.time() - t0) * 1000.0
            self._latencies.append(dt_ms)
            return res
        return {"ok": False, "error": "CoreWorker unreachable"}

    def diagnostics(self) -> dict:
        lats = sorted(self._latencies)
        p50 = round(lats[len(lats) // 2], 1) if lats else None
        p95 = round(lats[int(len(lats) * 0.95)], 1) if lats else None
        return {
            "generation": self._gen,
            "samples": len(lats),
            "p50Ms": p50,
            "p95Ms": p95,
            "stderr_tail": list(self._stderr_ring)[-20:],
        }
