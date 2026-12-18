"""
Per-App Security Policy, Confirmation Gates & Sliding-Window Rate Limiter.
Prevents all-or-nothing permissions when exposing desktop automation to AI agents.
"""
from collections import deque
import json
import os
import threading
import time

DEFAULT_POLICY = {
    "mode": "balanced",  # "strict" (allowlist required) | "balanced" (blocklist + gates) | "permissive"
    "allowed_apps": [],  # Non-empty in strict mode restricts control exclusively to listed apps
    "blocked_apps": [
        "keychain access",
        "钥匙串访问",
        "1password",
        "bitwarden",
        "keepassxc",
        "passwords",
        "密码",
    ],
    "allow_code_compile": False,  # Prefer declarative recipes; enable via policy.json or GYZH_ALLOW_CODE_COMPILE=1
    "allow_applescript": True,
    "allow_cdp_eval": True,
    "max_write_actions_per_minute": 120,
    "require_confirm_actions": ["send_message", "delete", "shutdown"],
}


class PolicyEngine:
    def __init__(self, policy_path: str = None, config_override: dict = None):
        self.policy_path = policy_path
        self._lock = threading.Lock()
        self._write_timestamps = deque()
        self._override = config_override

    def load(self) -> dict:
        cfg = dict(DEFAULT_POLICY)
        if self._override is not None:
            cfg.update(self._override)
        elif self.policy_path and os.path.isfile(self.policy_path):
            try:
                with open(self.policy_path, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
                if isinstance(user_cfg, dict):
                    cfg.update(user_cfg)
            except Exception:
                pass
        # Explicit environment variable overrides for operator convenience
        if os.environ.get("GYZH_ALLOW_CODE_COMPILE") == "1":
            cfg["allow_code_compile"] = True
        if os.environ.get("GYZH_POLICY_MODE"):
            cfg["mode"] = os.environ["GYZH_POLICY_MODE"].lower()
        return cfg

    def check_app(self, app_name: str, is_write: bool = False) -> tuple:
        cfg = self.load()
        target = (app_name or "").strip().lower()
        if not target:
            return True, None

        for blocked in cfg.get("blocked_apps") or []:
            bl = str(blocked).strip().lower()
            if bl and (bl == target or bl in target):
                return False, f"Blocked by security policy: app '{app_name}' matches protected blocklist entry '{blocked}'"

        mode = str(cfg.get("mode", "balanced")).lower()
        allowed = [str(a).strip().lower() for a in (cfg.get("allowed_apps") or []) if str(a).strip()]
        if mode == "strict" and is_write:
            if not any(al == target or al in target for al in allowed):
                return False, f"Denied in strict policy mode: '{app_name}' is not in policy.json allowed_apps"

        return True, None

    def check_rate_limit(self, is_write: bool) -> tuple:
        if not is_write:
            return True, None
        cfg = self.load()
        limit = int(cfg.get("max_write_actions_per_minute", 120))
        if limit <= 0:
            return True, None
        now = time.time()
        with self._lock:
            while self._write_timestamps and (now - self._write_timestamps[0]) > 60.0:
                self._write_timestamps.popleft()
            if len(self._write_timestamps) >= limit:
                return False, f"Rate limit exceeded: >{limit} write actions in the last 60s"
            self._write_timestamps.append(now)
        return True, None

    def check_tool(self, tool_name: str, args: dict) -> tuple:
        cfg = self.load()
        app = args.get("app") or ""

        if tool_name == "app_compile_adapter":
            if not cfg.get("allow_code_compile", False):
                return (
                    False,
                    "Arbitrary Python adapter compilation is disabled by default policy for safety. "
                    "Use declarative `app_save_recipe` / `app_run_recipe` instead, or enable `allow_code_compile: true` "
                    "in policy.json (or set GYZH_ALLOW_CODE_COMPILE=1).",
                )
            return self.check_rate_limit(is_write=True)

        if tool_name == "app_applescript" and not cfg.get("allow_applescript", True):
            return False, "AppleScript execution is disabled in policy.json"

        if tool_name == "app_cdp_eval" and not cfg.get("allow_cdp_eval", True):
            return False, "CDP JS evaluation is disabled in policy.json"

        read_only_tools = {"app_status", "app_probe", "app_inspect", "app_cdp_probe", "app_reverse_analyze", "app_register_hint", "app_list_recipes"}
        is_write = tool_name not in read_only_tools
        if tool_name == "app_act" and args.get("action") in ("wait_for", "ax_find"):
            is_write = False
        if tool_name == "app_find_image" and not args.get("click"):
            is_write = False
        if tool_name == "app_adapter_call":
            act = str(args.get("action", "")).lower()
            if any(act.startswith(p) for p in ("status", "list", "read", "get", "tabs", "active", "cdp_tabs", "cdp_read", "battery", "volume_get", "finder_state", "clipboard_get", "version")):
                is_write = False
            req_conf = [str(x).lower() for x in (cfg.get("require_confirm_actions") or [])]
            if act in req_conf and not (args.get("params") or {}).get("confirm"):
                return False, f"Confirmation gate: action '{act}' requires params.confirm=True"

        ok, err = self.check_app(app, is_write=is_write)
        if not ok:
            return False, err

        ok, err = self.check_rate_limit(is_write=is_write)
        if not ok:
            return False, err

        return True, None
