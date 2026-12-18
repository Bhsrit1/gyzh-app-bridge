"""
Structured JSONL Audit Log with Secret & Content Digest Redaction & Fast Tail Query (v3.3.0).
Sensitive payload fields (`text`, `script`, `expression`, `code`, `prompt`) are NEVER written
in plaintext to `logs/audit.jsonl`; only their length and 12-char SHA-256 digest are recorded.
"""
from collections import deque
import hashlib
import json
import os
import re
import threading
import time

REDACT_KEYS = {"password", "token", "secret", "api_key", "apikey", "authorization", "cookie", "key", "private_key"}
DIGEST_ONLY_KEYS = {"text", "script", "expression", "code", "prompt"}
SECRET_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{16,})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]{12,})", re.I),
]


def _digest_string(s: str) -> dict:
    return {
        "redacted": "digest_only",
        "len": len(s),
        "sha256": hashlib.sha256(s.encode("utf-8", "ignore")).hexdigest()[:12],
    }


def _redact_value(v):
    if isinstance(v, str):
        s = v
        for pat in SECRET_PATTERNS:
            s = pat.sub("[REDACTED]", s)
        return s[:200] + ("..." if len(s) > 200 else "")
    if isinstance(v, dict):
        return redact_params(v)
    if isinstance(v, list):
        return [_redact_value(x) for x in v[:10]]
    return v


def redact_params(params: dict) -> dict:
    if not isinstance(params, dict):
        return {}
    out = {}
    for k, v in params.items():
        kl = str(k).lower()
        if kl in REDACT_KEYS:
            out[k] = "[REDACTED]"
        elif kl in DIGEST_ONLY_KEYS and isinstance(v, str):
            out[k] = _digest_string(v)
        else:
            out[k] = _redact_value(v)
    return out


class AuditLog:
    def __init__(self, path: str, max_bytes: int = 5 * 1024 * 1024):
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(path), exist_ok=True)

    def _rotate_if_needed(self):
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) >= self.max_bytes:
                bak = self.path + ".1"
                if os.path.exists(bak):
                    os.unlink(bak)
                os.replace(self.path, bak)
        except Exception:
            pass

    def record(
        self,
        tool: str,
        args: dict,
        decision: str,
        ok: bool,
        elapsed_ms: float,
        session_id: str = "default",
        result_summary: dict = None,
        extra: dict = None,
    ):
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "epoch": round(time.time(), 3),
            "session": session_id,
            "tool": tool,
            "app": (args or {}).get("app") or (args or {}).get("adapter") or "",
            "ref": (args or {}).get("ref") or "",
            "decision": decision,  # allow | deny | error
            "ok": bool(ok),
            "toolMs": round(float(elapsed_ms), 1),
            "params": redact_params(args or {}),
        }
        if result_summary:
            entry["summary"] = result_summary
        if extra:
            entry.update(extra)

        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            self._rotate_if_needed()
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)

    def tail(self, n: int = 20, tool_filter: str = None, only_denied: bool = False) -> list:
        n = max(1, min(200, int(n or 20)))
        if not os.path.isfile(self.path):
            return []
        buf = deque(maxlen=n)
        with self._lock:
            with open(self.path, "r", encoding="utf-8", errors="ignore") as f:
                for raw in f:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except Exception:
                        continue
                    if tool_filter and obj.get("tool") != tool_filter:
                        continue
                    if only_denied and obj.get("decision") != "deny":
                        continue
                    buf.append(obj)
        return list(buf)
