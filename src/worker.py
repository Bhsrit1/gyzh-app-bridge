"""Persistent native Swift Worker manager with automatic crash recovery & rotating audit logs."""
import atexit
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import select
import subprocess
import threading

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
    """Thread-safe persistent NDJSON client to `gyzh-mac-core serve` with 1-shot crash recovery."""

    def __init__(self, core_bin: str = CORE_BIN):
        self.core_bin = core_bin
        self._lock = threading.Lock()
        self._proc = None
        self._req_seq = 0
        self._ready_info = {}
        atexit.register(self.stop)

    def _start_locked(self):
        self._stop_locked()
        self._proc = subprocess.Popen(
            [self.core_bin, "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        rlist, _, _ = select.select([self._proc.stdout], [], [], 3.0)
        if not rlist:
            self._stop_locked()
            raise RuntimeError("gyzh-mac-core serve failed to emit ready banner")
        line = self._proc.stdout.readline().strip()
        self._ready_info = json.loads(line) if line else {}
        logger.info("CoreWorker started pid=%s info=%s", self._proc.pid, self._ready_info)

    def _stop_locked(self):
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    try:
                        self._proc.stdin.write('{"id":0,"cmd":"shutdown","params":{}}\n')
                        self._proc.stdin.flush()
                    except Exception:
                        pass
                    self._proc.wait(timeout=1.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            finally:
                self._proc = None

    def ensure_started(self):
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self._start_locked()

    def stop(self):
        with self._lock:
            self._stop_locked()

    def call(self, cmd: str, params: dict = None, timeout: float = 25.0) -> dict:
        params = params or {}
        with self._lock:
            for attempt in range(2):
                try:
                    if self._proc is None or self._proc.poll() is not None:
                        self._start_locked()
                    self._req_seq += 1
                    rid = self._req_seq
                    payload = json.dumps({"id": rid, "cmd": cmd, "params": params}, ensure_ascii=False)
                    self._proc.stdin.write(payload + "\n")
                    self._proc.stdin.flush()

                    rlist, _, _ = select.select([self._proc.stdout], [], [], timeout)
                    if not rlist:
                        logger.warning("CoreWorker timeout on cmd=%s (attempt %d), restarting", cmd, attempt + 1)
                        self._stop_locked()
                        if attempt == 0:
                            continue
                        return {"ok": False, "error": f"Native worker timed out after {timeout}s on {cmd}"}

                    raw = self._proc.stdout.readline()
                    if not raw:
                        logger.warning("CoreWorker EOF on cmd=%s (attempt %d), restarting", cmd, attempt + 1)
                        self._stop_locked()
                        if attempt == 0:
                            continue
                        return {"ok": False, "error": f"Native worker crashed on {cmd}"}
                    return json.loads(raw)
                except Exception as e:
                    logger.exception("CoreWorker error on cmd=%s: %s", cmd, e)
                    self._stop_locked()
                    if attempt == 1:
                        return {"ok": False, "error": str(e)}
            return {"ok": False, "error": "CoreWorker unreachable"}
