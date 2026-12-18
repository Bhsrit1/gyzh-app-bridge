"""
Hardened Per-App Security Policy, Script Body Scanner, Circuit Breaker & Per-Step Rate Limiter.
Closes bypass vectors:
  - Enforces protection by both App Name and Bundle ID (and syncs policy down to Swift worker)
  - Rejects untargeted global writes (click_xy/type/hotkey/drag without app/ref) in balanced/strict modes
  - Scans AppleScript / JXA source text for references to blocked apps (e.g. `tell application "1Password"`)
  - Counts rate limits per step AND per app
  - Trips a 30s per-app circuit breaker after consecutive failures
  - Enforces confirmation gates for sensitive actions and recipe saves
"""
from collections import defaultdict, deque
import json
import os
import re
import threading
import time

DEFAULT_POLICY = {
    "mode": "balanced",  # "strict" | "balanced" | "permissive"
    "allowed_apps": [],
    "allowed_bundle_ids": [],
    "blocked_apps": [
        "keychain access",
        "钥匙串访问",
        "1password",
        "bitwarden",
        "keepassxc",
        "passwords",
        "密码",
    ],
    "blocked_bundle_ids": [
        "com.apple.keychainaccess",
        "com.1password.1password",
        "com.agilebits.onepassword7",
        "com.bitwarden.desktop",
        "org.keepassxc.keepassxc",
        "com.apple.passwords",
    ],
    "allow_untargeted_write": False,
    "allow_code_compile": False,
    "allow_applescript": True,
    "allow_cdp_eval": True,
    "allow_trusted_recipe_steps": False,  # Controls applescript / cdp_eval inside recipes
    "allow_readonly_recipe_adapters": True,  # Allows read-only adapter calls in recipes (e.g. status/battery/read_messages)
    "max_write_steps_per_minute": 120,
    "max_write_steps_per_app_per_minute": 60,
    "circuit_breaker_failures": 5,
    "circuit_breaker_cooldown_sec": 30,
    "require_confirm_actions": ["send_message", "delete", "purchase", "password", "shutdown"],
}

READONLY_ADAPTER_PREFIXES = (
    "status", "list", "read", "get", "tabs", "active",
    "cdp_tabs", "cdp_read", "battery", "volume_get",
    "finder_state", "clipboard_get", "version", "ping",
)


def is_readonly_adapter_action(action: str) -> bool:
    a = str(action or "").lower().strip()
    return any(a == p or a.startswith(p) for p in READONLY_ADAPTER_PREFIXES)


class PolicyEngine:
    def __init__(self, policy_path: str = None, config_override: dict = None):
        self.policy_path = policy_path
        self._lock = threading.Lock()
        self._global_write_ts = deque()
        self._app_write_ts = defaultdict(deque)
        self._fail_streaks = defaultdict(int)
        self._circuit_until = {}  # app_key -> unix ts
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
        if os.environ.get("GYZH_ALLOW_CODE_COMPILE") == "1":
            cfg["allow_code_compile"] = True
        if os.environ.get("GYZH_POLICY_MODE"):
            cfg["mode"] = os.environ["GYZH_POLICY_MODE"].lower()
        return cfg

    def export_for_worker(self) -> dict:
        cfg = self.load()
        return {
            "mode": cfg.get("mode", "balanced"),
            "blockedBundleIds": list(cfg.get("blocked_bundle_ids") or []),
            "blockedNames": list(cfg.get("blocked_apps") or []),
            "allowedBundleIds": list(cfg.get("allowed_bundle_ids") or []),
            "allowedNames": list(cfg.get("allowed_apps") or []),
        }

    def record_outcome(self, app_key: str, ok: bool):
        key = (app_key or "").strip().lower()
        if not key:
            return
        cfg = self.load()
        threshold = int(cfg.get("circuit_breaker_failures", 5))
        cooldown = float(cfg.get("circuit_breaker_cooldown_sec", 30))
        with self._lock:
            if ok:
                self._fail_streaks[key] = 0
                self._circuit_until.pop(key, None)
            else:
                self._fail_streaks[key] += 1
                if threshold > 0 and self._fail_streaks[key] >= threshold:
                    self._circuit_until[key] = time.time() + cooldown
                    self._fail_streaks[key] = 0

    def check_circuit(self, app_key: str) -> tuple:
        key = (app_key or "").strip().lower()
        if not key:
            return True, None
        now = time.time()
        with self._lock:
            until = self._circuit_until.get(key, 0)
            if until > now:
                return False, f"Circuit breaker open for '{app_key}' ({until - now:.1f}s remaining after repeated failures)"
            if until > 0:
                self._circuit_until.pop(key, None)
        return True, None

    def check_app(self, app_name: str, is_write: bool = False, bundle_id: str = "") -> tuple:
        cfg = self.load()
        target = (app_name or "").strip().lower()
        bid = (bundle_id or "").strip().lower()

        if target or bid:
            ok_cb, err_cb = self.check_circuit(bid or target)
            if not ok_cb:
                return False, err_cb

        for blocked in cfg.get("blocked_apps") or []:
            bl = str(blocked).strip().lower()
            if bl and target and (bl == target or bl in target):
                return False, f"Blocked by security policy: app '{app_name}' matches protected blocklist '{blocked}'"

        for bbid in cfg.get("blocked_bundle_ids") or []:
            bl = str(bbid).strip().lower()
            if bl and ((bid and (bl == bid or bl in bid)) or (target and bl in target)):
                return False, f"Blocked by security policy: bundleId '{bundle_id or app_name}' matches protected blocklist '{bbid}'"

        mode = str(cfg.get("mode", "balanced")).lower()
        if mode == "strict" and is_write:
            allowed_names = [str(a).strip().lower() for a in (cfg.get("allowed_apps") or []) if str(a).strip()]
            allowed_bids = [str(a).strip().lower() for a in (cfg.get("allowed_bundle_ids") or []) if str(a).strip()]
            name_ok = bool(target) and any(al == target or al in target for al in allowed_names)
            bid_ok = bool(bid) and any(al == bid or al in bid for al in allowed_bids)
            target_as_bid = bool(target) and any(al == target for al in allowed_bids)
            if not (name_ok or bid_ok or target_as_bid):
                return False, f"Denied in strict policy mode: '{app_name or bundle_id}' is not in allowed_apps/allowed_bundle_ids"

        return True, None

    def check_script_body(self, script: str) -> tuple:
        """Scan AppleScript/JXA text for mentions of blocked sensitive apps."""
        cfg = self.load()
        low = (script or "").lower()
        for blocked in list(cfg.get("blocked_apps") or []) + list(cfg.get("blocked_bundle_ids") or []):
            bl = str(blocked).strip().lower()
            if len(bl) >= 3 and bl in low:
                return False, f"Blocked by security policy: script references protected app '{blocked}'"
        return True, None

    def check_rate_limit(self, is_write: bool, app_key: str = "", cost: int = 1) -> tuple:
        if not is_write:
            return True, None
        cfg = self.load()
        g_limit = int(cfg.get("max_write_steps_per_minute", cfg.get("max_write_actions_per_minute", 120)))
        a_limit = int(cfg.get("max_write_steps_per_app_per_minute", 60))
        cost = max(1, int(cost))
        now = time.time()
        akey = (app_key or "_global").strip().lower()

        with self._lock:
            while self._global_write_ts and (now - self._global_write_ts[0]) > 60.0:
                self._global_write_ts.popleft()
            if g_limit > 0 and (len(self._global_write_ts) + cost) > g_limit:
                return False, f"Global write rate limit exceeded: >{g_limit} write steps in 60s"

            dq = self._app_write_ts[akey]
            while dq and (now - dq[0]) > 60.0:
                dq.popleft()
            if a_limit > 0 and akey != "_global" and (len(dq) + cost) > a_limit:
                return False, f"Per-app write rate limit exceeded for '{app_key}': >{a_limit} write steps in 60s"

            for _ in range(cost):
                self._global_write_ts.append(now)
                if akey != "_global":
                    dq.append(now)
        return True, None

    def check_step_write_target(self, action: str, args: dict) -> tuple:
        """Reject untargeted global writes (click_xy/type/hotkey/drag without app or ref) in balanced/strict."""
        cfg = self.load()
        mode = str(cfg.get("mode", "balanced")).lower()
        if mode == "permissive" or cfg.get("allow_untargeted_write", False):
            return True, None
        if action in ("click_xy", "type", "hotkey", "drag", "scroll", "click_text", "click_image"):
            has_target = bool((args.get("app") or "").strip()) or bool((args.get("ref") or "").strip())
            if not has_target:
                return False, f"Untargeted global write '{action}' rejected by policy (provide target 'app' or '@ref')"
        return True, None

    def check_tool(self, tool_name: str, args: dict) -> tuple:
        cfg = self.load()
        args = args or {}
        app = str(args.get("app") or "")

        if tool_name == "app_compile_adapter":
            if not cfg.get("allow_code_compile", False):
                return (
                    False,
                    "Arbitrary Python adapter compilation is disabled by default policy. "
                    "Use declarative `app_save_recipe` / `app_run_recipe`, or enable `allow_code_compile: true` "
                    "in policy.json (or set GYZH_ALLOW_CODE_COMPILE=1).",
                )
            return self.check_rate_limit(is_write=True, app_key="_compile")

        if tool_name == "app_save_recipe":
            if not args.get("confirm"):
                return False, "Confirmation gate: app_save_recipe requires confirm=True"
            return self.check_rate_limit(is_write=True, app_key="_recipe")

        if tool_name == "app_applescript":
            if not cfg.get("allow_applescript", True):
                return False, "AppleScript execution is disabled in policy.json"
            ok_s, err_s = self.check_script_body(str(args.get("script") or ""))
            if not ok_s:
                return False, err_s
            return self.check_rate_limit(is_write=True, app_key="_applescript")

        if tool_name == "app_cdp_eval":
            if not cfg.get("allow_cdp_eval", True):
                return False, "CDP JS evaluation is disabled in policy.json"
            return self.check_rate_limit(is_write=True, app_key="_cdp")

        read_only_tools = {
            "app_status", "app_probe", "app_inspect", "app_cdp_probe",
            "app_reverse_analyze", "app_register_hint", "app_list_recipes", "app_audit_tail",
        }
        is_write = tool_name not in read_only_tools

        if tool_name == "app_act":
            act = str(args.get("action", ""))
            if act in ("wait_for", "ax_find"):
                is_write = False
            else:
                ok_t, err_t = self.check_step_write_target(act, args)
                if not ok_t:
                    return False, err_t

        if tool_name == "app_find_image" and not args.get("click"):
            is_write = False
        elif tool_name == "app_find_image" and args.get("click"):
            ok_t, err_t = self.check_step_write_target("click_image", args)
            if not ok_t:
                return False, err_t

        if tool_name == "app_adapter_call":
            act = str(args.get("action", "")).lower()
            app = app or str(args.get("adapter") or "")
            if is_readonly_adapter_action(act):
                is_write = False
            req_conf = [str(x).lower() for x in (cfg.get("require_confirm_actions") or [])]
            if act in req_conf and not (args.get("params") or {}).get("confirm"):
                return False, f"Confirmation gate: action '{act}' requires params.confirm=True"

        # app_batch and app_run_recipe charge per-step limits inside batch execution
        if tool_name in ("app_batch", "app_run_recipe"):
            ok_a, err_a = self.check_app(app, is_write=False)
            return ok_a, err_a

        ok, err = self.check_app(app, is_write=is_write)
        if not ok:
            return False, err

        ok, err = self.check_rate_limit(is_write=is_write, app_key=app)
        if not ok:
            return False, err

        return True, None
