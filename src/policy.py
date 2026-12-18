"""
Hardened Per-App Security Policy, Fail-Closed Loader, Circuit Breaker & Per-Step Rate Limiter (v3.3.0).
Security guarantees:
  - Fail-closed on malformed/unreadable policy.json (denies all writes & exposes `policy_error`)
  - Script execution (`allow_applescript`, `allow_cdp_eval`) disabled by default; explicit opt-in required
  - Recipe trust anchor (`recipe_sha256_allowlist`) is AND-gated with script switches (never bypasses them)
  - Adapter file SHA-256 allowlist (`adapter_sha256_allowlist` / `enforce_adapter_allowlist`) prevents tampering
  - Enforces protection by both App Name and Bundle ID (and syncs policy down to Swift worker)
  - Rejects untargeted global writes in balanced/strict modes
  - Counts rate limits per step AND per app, with a 30s per-app circuit breaker
"""
from collections import defaultdict, deque
import hashlib
import json
import os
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
    "allow_applescript": False,
    "allow_cdp_eval": False,
    "allow_trusted_recipe_steps": False,  # Must ALSO satisfy allow_applescript / allow_cdp_eval (AND)
    "allow_readonly_recipe_adapters": True,
    "recipe_sha256_allowlist": [],  # Optional trust anchor: if non-empty, only listed recipe hashes may run
    "adapter_sha256_allowlist": {},  # Optional: {"adapter_id": "<sha256>"} verified before execution
    "enforce_adapter_allowlist": False,  # If True, every adapter must be present & match adapter_sha256_allowlist
    "max_write_steps_per_minute": 120,
    "max_write_steps_per_app_per_minute": 60,
    "circuit_breaker_failures": 5,
    "circuit_breaker_cooldown_sec": 30,
    "require_confirm_actions": ["send_message", "delete", "purchase", "password", "shutdown"],
}

READONLY_ADAPTER_PREFIXES = (
    "status", "list", "read", "get", "tabs", "active",
    "cdp_tabs", "cdp_read", "cdp_status", "cdp_list",
    "battery", "volume_get", "finder_state", "clipboard_get",
    "version", "ping",
)


def is_readonly_adapter_action(action: str) -> bool:
    a = str(action or "").lower().strip()
    return any(a == p or a.startswith(p) for p in READONLY_ADAPTER_PREFIXES)


def compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class PolicyEngine:
    def __init__(self, policy_path: str = None, config_override: dict = None):
        self.policy_path = policy_path
        self._lock = threading.Lock()
        self._global_write_ts = deque()
        self._app_write_ts = defaultdict(deque)
        self._fail_streaks = defaultdict(int)
        self._circuit_until = {}  # app_key -> unix ts
        self._override = config_override
        self._last_error = None

    def get_mtime(self) -> float:
        if not self.policy_path or not os.path.isfile(self.policy_path):
            return 0.0
        try:
            return os.path.getmtime(self.policy_path)
        except OSError:
            return -1.0

    def load(self) -> dict:
        cfg = dict(DEFAULT_POLICY)
        policy_error = None
        if self._override is not None:
            cfg.update(self._override)
        elif self.policy_path and os.path.exists(self.policy_path):
            try:
                with open(self.policy_path, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
                if not isinstance(user_cfg, dict):
                    raise ValueError("policy.json root must be a JSON object")
                cfg.update(user_cfg)
            except Exception as e:
                policy_error = f"Malformed policy.json ({self.policy_path}): {e}"
                cfg["mode"] = "fail_closed"
                cfg["allow_applescript"] = False
                cfg["allow_cdp_eval"] = False
                cfg["allow_code_compile"] = False
                cfg["allow_untargeted_write"] = False
                cfg["allow_trusted_recipe_steps"] = False

        if not policy_error:
            if os.environ.get("GYZH_ALLOW_CODE_COMPILE") == "1":
                cfg["allow_code_compile"] = True
            if os.environ.get("GYZH_POLICY_MODE"):
                cfg["mode"] = os.environ["GYZH_POLICY_MODE"].lower()

        cfg["_policy_error"] = policy_error
        self._last_error = policy_error
        return cfg

    @property
    def last_error(self):
        return self._last_error

    def export_for_worker(self) -> dict:
        cfg = self.load()
        return {
            "mode": cfg.get("mode", "balanced"),
            "failClosed": bool(cfg.get("_policy_error")),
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
        if cfg.get("_policy_error") and is_write:
            return False, f"Fail-closed policy error (writes denied): {cfg['_policy_error']}"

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

    def check_adapter_integrity(self, adapter_id: str, file_path: str) -> tuple:
        """Verify adapter file SHA-256 against policy.json adapter_sha256_allowlist when configured."""
        cfg = self.load()
        if cfg.get("_policy_error"):
            return False, f"Fail-closed policy error (adapter execution denied): {cfg['_policy_error']}"
        allowlist = cfg.get("adapter_sha256_allowlist") or {}
        enforced = bool(cfg.get("enforce_adapter_allowlist", False))
        expected = allowlist.get(adapter_id)
        if not enforced and not expected:
            return True, None
        if not expected:
            return False, f"Adapter '{adapter_id}' is not registered in policy.json adapter_sha256_allowlist"
        if not file_path or not os.path.isfile(file_path):
            return False, f"Adapter file missing for integrity check: '{adapter_id}'"
        actual = compute_file_sha256(file_path)
        if actual.lower() != str(expected).strip().lower():
            return (
                False,
                f"Adapter '{adapter_id}' SHA-256 mismatch (expected {str(expected)[:12]}..., got {actual[:12]}...)",
            )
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

        read_only_tools = {
            "app_status", "app_probe", "app_inspect", "app_cdp_probe",
            "app_reverse_analyze", "app_register_hint", "app_list_recipes", "app_audit_tail",
        }
        is_write = tool_name not in read_only_tools

        if tool_name == "app_act" and str(args.get("action", "")) in ("wait_for", "ax_find"):
            is_write = False
        if tool_name == "app_find_image" and not args.get("click"):
            is_write = False
        if tool_name == "app_adapter_call" and is_readonly_adapter_action(args.get("action", "")):
            is_write = False

        # Fail-closed guard: any malformed policy.json blocks all write operations immediately
        if cfg.get("_policy_error") and is_write:
            return False, f"Fail-closed policy error (writes denied): {cfg['_policy_error']}"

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
            if not cfg.get("allow_applescript", False):
                return (
                    False,
                    "AppleScript/JXA execution is disabled by default policy "
                    "(enable allow_applescript: true in policy.json to opt in)",
                )
            return self.check_rate_limit(is_write=True, app_key="_applescript")

        if tool_name == "app_cdp_eval":
            if not cfg.get("allow_cdp_eval", False):
                return (
                    False,
                    "CDP JS evaluation is disabled by default policy "
                    "(enable allow_cdp_eval: true in policy.json to opt in)",
                )
            return self.check_rate_limit(is_write=True, app_key="_cdp")

        if tool_name == "app_act" and is_write:
            ok_t, err_t = self.check_step_write_target(str(args.get("action", "")), args)
            if not ok_t:
                return False, err_t

        if tool_name == "app_find_image" and args.get("click"):
            ok_t, err_t = self.check_step_write_target("click_image", args)
            if not ok_t:
                return False, err_t

        if tool_name == "app_adapter_call":
            act = str(args.get("action", "")).lower()
            app = app or str(args.get("adapter") or "")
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
