"""
Thread-Safe Persistent Native Swift Worker (Queue-Driven Reader + Stderr Ring Buffer + Latency Metrics).
Fixes the classic `select()` + `TextIOWrapper` buffering false-timeout hazard by dedicating
asynchronous stdout/stderr reader threads with per-request `queue.Queue` correlation by `rid`.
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
    """Persistent NDJSON worker with dedicated reader threads, stderr ring buffer, p50/p95 stats & crash recovery."""

    def __init__(self, core_bin: str = CORE_BIN, policy_provider=None):
        self.core_bin = core_bin
        self._policy_provider = policy_provider
        self._lifecycle_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending = {}  # rid -> queue.Queue(1)
        self._ready_queue = queue.Queue(maxsize=4)
        self._stderr_ring = deque(maxlen=50)
        self._latencies = deque(maxlen=200)
        self._proc = None
        self._req_seq = 0
        self._ready_info = {}
        atexit.register(self.stop)

    def _stdout_reader(self, proc):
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
                        self._ready_queue.put_nowait(msg)
                    except queue.Full:
                        pass
                    continue
                rid = msg.get("id")
                with self._pending_lock:
                    q = self._pending.pop(rid, None)
                if q is not None:
                    q.put(msg)
        except Exception as e:
            self._stderr_ring.append(f"[stdout_reader] {e}")
        finally:
            # Wake up any waiters immediately on EOF / crash
            with self._pending_lock:
                waiters = list(self._pending.values())
                self._pending.clear()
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

        proc = subprocess.Popen(
            [self.core_bin, "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._proc = proc
        threading.Thread(target=self._stdout_reader, args=(proc,), daemon=True).start()
        threading.Thread(target=self._stderr_reader, args=(proc,), daemon=True).start()

        try:
            self._ready_info = self._ready_queue.get(timeout=4.0)
        except queue.Empty:
            self._stop_locked()
            raise RuntimeError("gyzh-mac-core serve failed to emit ready banner")

        logger.info("CoreWorker started pid=%s info=%s", proc.pid, self._ready_info)
        # Immediately push active security policy down to native Swift worker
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
        if proc is None or proc.poll() is not None:
            return {"ok": False, "error": "Worker not running", "_eof": True}
        q = queue.Queue(maxsize=1)
        with self._write_lock:
            self._req_seq += 1
            rid = self._req_seq
            with self._pending_lock:
                self._pending[rid] = q
            try:
                payload = json.dumps({"id": rid, "cmd": cmd, "params": params}, ensure_ascii=False)
                proc.stdin.write(payload + "\n")
                proc.stdin.flush()
            except Exception as e:
                with self._pending_lock:
                    self._pending.pop(rid, None)
                return {"ok": False, "error": str(e), "_eof": True}

        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop(rid, None)
            return {"ok": False, "error": f"Native worker timed out after {timeout}s on {cmd}", "_timeout": True}

    def call(self, cmd: str, params: dict = None, timeout: float = 25.0) -> dict:
        params = params or {}
        t0 = time.time()
        for attempt in range(2):
            with self._lifecycle_lock:
                if self._proc is None or self._proc.poll() is not None:
                    try:
                        self._start_locked()
                    except Exception as e:
                        if attempt == 1:
                            return {"ok": False, "error": str(e)}
                        continue
            res = self._send_once_unlocked(cmd, params, timeout=timeout)
            if res.get("_eof") or res.get("_timeout"):
                logger.warning("CoreWorker %s on cmd=%s (attempt %d), restarting", "timeout" if res.get("_timeout") else "eof", cmd, attempt + 1)
                with self._lifecycle_lock:
                    self._stop_locked()
                if attempt == 0:
                    continue
                res.pop("_eof", None)
                res.pop("_timeout", None)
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
            "samples": len(lats),
            "p50Ms": p50,
            "p95Ms": p95,
            "stderr_tail": list(self._stderr_ring)[-20:],
        }
