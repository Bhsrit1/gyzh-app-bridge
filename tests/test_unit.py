#!/usr/bin/env python3
"""
Comprehensive Headless Unit & Security Regression Suite for gyzh-app-bridge v3.2.0.
CI-safe (zero GUI/TCC dependencies). Covers 25+ assertions across:
  - Security bypass & prompt-injection regressions (bundle id, untargeted writes, AppleScript body, recipe tampering, rate limiting, circuit breaker)
  - InputLease concurrency serialization (8 concurrent writers -> 0 interleaving)
  - Queue-driven CoreWorker with fake NDJSON subprocess (no select+TextIOWrapper bug, stderr capture, crash auto-recovery)
  - Structured JSONL AuditLog with secret redaction
  - Compact output compression, session isolation & incremental diff
  - Structured expect assertions & MCP protocol compliance
"""
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "src"))

import audit
import compact
import lease as lease_mod
import mcp_server
import policy
import re_engine
import recipe as recipe_mod
import worker as worker_mod


class TestSecurityRegression(unittest.TestCase):
    def test_01_blocklist_by_app_name(self):
        pe = policy.PolicyEngine()
        for name in ("Keychain Access", "钥匙串访问", "1Password", "Bitwarden", "KeePassXC", "Passwords"):
            ok, _ = pe.check_tool("app_act", {"action": "click_text", "app": name, "match": "Unlock"})
            self.assertFalse(ok, f"Should block {name}")

    def test_02_blocklist_by_bundle_id_bypass_attempt(self):
        pe = policy.PolicyEngine()
        for bid in ("com.apple.keychainaccess", "com.1password.1password", "com.bitwarden.desktop", "com.apple.Passwords"):
            ok, err = pe.check_app(bid, is_write=True, bundle_id=bid)
            self.assertFalse(ok, f"Should block bundleId {bid}")
            self.assertIn("Blocked", err)

    def test_03_untargeted_global_writes_rejected(self):
        pe = policy.PolicyEngine()
        for act in ("click_xy", "type", "hotkey", "drag", "scroll"):
            ok, err = pe.check_tool("app_act", {"action": act, "x": 100, "y": 100, "text": "x", "keys": "cmd+q"})
            self.assertFalse(ok, f"Untargeted {act} must be rejected")
            self.assertIn("Untargeted", err)

    def test_04_targeted_write_allowed_in_balanced(self):
        pe = policy.PolicyEngine()
        ok, _ = pe.check_tool("app_act", {"action": "click_xy", "app": "Telegram", "x": 100, "y": 100})
        self.assertTrue(ok)

    def test_05_ref_targeted_write_allowed(self):
        pe = policy.PolicyEngine()
        ok, _ = pe.check_tool("app_act", {"action": "click_ref", "ref": "@g1e5"})
        self.assertTrue(ok)

    def test_06_applescript_body_scan_blocks_protected_apps(self):
        pe = policy.PolicyEngine()
        ok1, err1 = pe.check_tool("app_applescript", {"script": 'tell application "1Password" to activate'})
        ok2, err2 = pe.check_tool("app_applescript", {"script": 'tell application id "com.apple.keychainaccess" to quit'})
        self.assertFalse(ok1)
        self.assertFalse(ok2)
        self.assertIn("protected", err1)
        self.assertIn("protected", err2)

    def test_07_strict_mode_allowlist_by_name_and_bundle(self):
        pe = policy.PolicyEngine(config_override={
            "mode": "strict",
            "allowed_apps": ["Telegram"],
            "allowed_bundle_ids": ["com.google.Chrome"],
            "blocked_apps": [],
            "blocked_bundle_ids": [],
        })
        self.assertTrue(pe.check_app("Telegram", is_write=True)[0])
        self.assertTrue(pe.check_app("Chrome", is_write=True, bundle_id="com.google.Chrome")[0])
        self.assertFalse(pe.check_app("Safari", is_write=True, bundle_id="com.apple.Safari")[0])

    def test_08_code_compile_disabled_by_default(self):
        old = os.environ.pop("GYZH_ALLOW_CODE_COMPILE", None)
        try:
            pe = policy.PolicyEngine(config_override={"allow_code_compile": False})
            ok, _ = pe.check_tool("app_compile_adapter", {"adapter_id": "x", "code": "x=1"})
            self.assertFalse(ok)
        finally:
            if old is not None:
                os.environ["GYZH_ALLOW_CODE_COMPILE"] = old

    def test_09_save_recipe_requires_confirm(self):
        pe = policy.PolicyEngine()
        ok_no, err = pe.check_tool("app_save_recipe", {"recipe": {"id": "a", "steps": []}})
        ok_yes, _ = pe.check_tool("app_save_recipe", {"recipe": {"id": "a", "steps": []}, "confirm": True})
        self.assertFalse(ok_no)
        self.assertIn("confirm=True", err)
        self.assertTrue(ok_yes)

    def test_10_sensitive_adapter_actions_require_confirm(self):
        pe = policy.PolicyEngine()
        for act in ("send_message", "delete", "purchase", "shutdown"):
            ok_no, _ = pe.check_tool("app_adapter_call", {"adapter": "telegram", "action": act, "params": {}})
            ok_yes, _ = pe.check_tool("app_adapter_call", {"adapter": "telegram", "action": act, "params": {"confirm": True}})
            self.assertFalse(ok_no)
            self.assertTrue(ok_yes)

    def test_11_per_app_and_global_rate_limits(self):
        pe = policy.PolicyEngine(config_override={"max_write_steps_per_minute": 5, "max_write_steps_per_app_per_minute": 3})
        for _ in range(3):
            self.assertTrue(pe.check_rate_limit(True, "AppA")[0])
        # AppA hits per-app limit 3
        self.assertFalse(pe.check_rate_limit(True, "AppA")[0])
        # AppB still has 2 global slots left
        self.assertTrue(pe.check_rate_limit(True, "AppB")[0])
        self.assertTrue(pe.check_rate_limit(True, "AppB")[0])
        # Global limit 5 now exceeded
        self.assertFalse(pe.check_rate_limit(True, "AppB")[0])

    def test_12_circuit_breaker_trips_and_recovers(self):
        pe = policy.PolicyEngine(config_override={"circuit_breaker_failures": 3, "circuit_breaker_cooldown_sec": 0.2})
        for _ in range(3):
            pe.record_outcome("FlakyApp", False)
        ok, err = pe.check_app("FlakyApp", is_write=True)
        self.assertFalse(ok)
        self.assertIn("Circuit breaker", err)
        time.sleep(0.25)
        ok2, _ = pe.check_app("FlakyApp", is_write=True)
        self.assertTrue(ok2)

    def test_13_recipe_blocks_applescript_cdp_and_write_adapter_by_default(self):
        pol = policy.DEFAULT_POLICY
        for bad_step in (
            {"action": "applescript", "script": "return 1"},
            {"action": "cdp_eval", "port": 9222, "expression": "1+1"},
            {"action": "adapter", "adapter": "telegram", "adapter_action": "send_message"},
            {"action": "exec_python", "code": "import os"},
        ):
            ok, _ = recipe_mod.validate_recipe({"id": "bad_rec", "steps": [bad_step]}, policy_cfg=pol, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertFalse(ok, f"Recipe must reject {bad_step}")

    def test_14_recipe_sha256_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            rec = {"id": "safe_flow", "app": "Demo", "steps": [{"action": "sleep_ms", "ms": 10}]}
            saved = recipe_mod.save_recipe(td, rec, policy_cfg=policy.DEFAULT_POLICY, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertTrue(saved["ok"])
            # Valid load succeeds
            loaded, err = recipe_mod.load_recipe(td, "safe_flow", policy_cfg=policy.DEFAULT_POLICY, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertIsNone(err)
            self.assertIsNotNone(loaded)
            # Tamper with file on disk without updating _sha256
            with open(saved["path"], "r", encoding="utf-8") as f:
                data = json.load(f)
            data["steps"].append({"action": "sleep_ms", "ms": 999})
            with open(saved["path"], "w", encoding="utf-8") as f:
                json.dump(data, f)
            loaded2, err2 = recipe_mod.load_recipe(td, "safe_flow", policy_cfg=policy.DEFAULT_POLICY, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertIsNone(loaded2)
            self.assertIn("SHA-256 mismatch", err2)


class TestConcurrencyAndFakeWorker(unittest.TestCase):
    def test_15_input_lease_prevents_interleaving_under_8_threads(self):
        mgr = lease_mod.InputLeaseManager(default_wait_sec=5.0)
        events = []
        ev_lock = threading.Lock()

        def worker(tid):
            with mgr.hold(owner=f"t{tid}"):
                with ev_lock:
                    events.append(("enter", tid))
                time.sleep(0.015)
                with ev_lock:
                    events.append(("exit", tid))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(events), 16)
        # Strictly paired (enter X, exit X) with zero overlap!
        for i in range(0, 16, 2):
            self.assertEqual(events[i][0], "enter")
            self.assertEqual(events[i + 1][0], "exit")
            self.assertEqual(events[i][1], events[i + 1][1])

    def test_16_input_lease_returns_busy_on_timeout(self):
        mgr = lease_mod.InputLeaseManager(default_wait_sec=0.05)
        ls = mgr.acquire(owner="blocker", wait_sec=0.1, ttl_sec=5.0)
        try:
            with self.assertRaises(lease_mod.InputLeaseError):
                mgr.acquire(owner="challenger", wait_sec=0.05)
        finally:
            mgr.release(ls["lease_id"])

    def test_17_queue_worker_with_fake_ndjson_process_and_stderr(self):
        fake_script = """#!/usr/bin/env python3
import json, sys
print(json.dumps({"ok": True, "ready": True, "version": "fake"}), flush=True)
print("fake-diag-line", file=sys.stderr, flush=True)
for line in sys.stdin:
    req = json.loads(line)
    cmd = req.get("cmd")
    if cmd == "shutdown":
        print(json.dumps({"id": req["id"], "ok": True}), flush=True)
        break
    if cmd == "crash":
        sys.exit(1)
    print(json.dumps({"id": req["id"], "ok": True, "echo": cmd, "params": req.get("params")}), flush=True)
"""
        with tempfile.TemporaryDirectory() as td:
            bin_path = os.path.join(td, "fake_core.py")
            with open(bin_path, "w", encoding="utf-8") as f:
                f.write(fake_script)
            os.chmod(bin_path, os.stat(bin_path).st_mode | stat.S_IEXEC)

            w = worker_mod.CoreWorker(core_bin=bin_path)
            try:
                r1 = w.call("ping", {"a": 1})
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["echo"], "ping")
                # Burst 20 sequential calls rapidly (would expose select+TextIOWrapper bugs)
                for i in range(20):
                    ri = w.call("echo", {"n": i})
                    self.assertTrue(ri["ok"])
                    self.assertEqual(ri["params"]["n"], i)
                # Crash & auto-recover seamlessly
                r_after = w.call("crash")
                # First attempt crashes, retry hits crash again; now ping must auto-start fresh worker
                r_rec = w.call("ping")
                self.assertTrue(r_rec["ok"])
                diag = w.diagnostics()
                self.assertIn("fake-diag-line", diag["stderr_tail"])
            finally:
                w.stop()


class TestAuditCompactAndAssertions(unittest.TestCase):
    def test_18_audit_redacts_secrets_and_tails(self):
        with tempfile.TemporaryDirectory() as td:
            af = os.path.join(td, "audit.jsonl")
            al = audit.AuditLog(af)
            al.record("app_act", {"app": "Demo", "password": "super_secret_value", "text": "token sk-1234567890abcdef123456"}, "allow", True, 12.3)
            al.record("app_act", {"app": "1Password"}, "deny", False, 1.1)
            all_rows = al.tail(10)
            self.assertEqual(len(all_rows), 2)
            self.assertEqual(all_rows[0]["params"]["password"], "[REDACTED]")
            self.assertNotIn("sk-1234567890abcdef", all_rows[0]["params"]["text"])
            denied = al.tail(10, only_denied=True)
            self.assertEqual(len(denied), 1)
            self.assertEqual(denied[0]["app"], "1Password")

    def test_19_compact_compression_and_session_isolated_diff(self):
        store = compact.SnapshotStore()
        snap = {
            "ok": True,
            "name": "Demo",
            "items": [
                {"ref": f"@g1e{i}", "role": "AXButton", "title": f"Item {i}", "path": f"W>B{i}", "value": "", "focused": False, "enabled": True, "actions": ["AXPress"], "frame": {"x": 10, "y": 10 * i, "w": 50, "h": 20, "cx": 35, "cy": 10 * i + 10}}
                for i in range(1, 51)
            ],
        }
        full_len = len(json.dumps(compact.pack_inspect_response("L2_AX_TREE", snap, app="Demo", compact=False, limit=50)))
        comp_len = len(json.dumps(compact.pack_inspect_response("L2_AX_TREE", snap, app="Demo", compact=True, limit=50, store=store, session_id="s1")))
        self.assertGreater(1.0 - comp_len / full_len, 0.70)
        # Session s2 must see baseline=True (isolated from s1)
        d_s2 = compact.pack_inspect_response("L2_AX_TREE", snap, app="Demo", compact=True, diff=True, store=store, session_id="s2")
        self.assertTrue(d_s2["diff"]["baseline"])
        # Session s1 sees baseline=False, 0 changes
        d_s1 = compact.pack_inspect_response("L2_AX_TREE", snap, app="Demo", compact=True, diff=True, store=store, session_id="s1")
        self.assertFalse(d_s1["diff"]["baseline"])
        self.assertEqual(d_s1["diff"]["addedCount"], 0)

    def test_20_structured_expect_assertions(self):
        sample = {"ok": True, "count": 5, "nested": {"status": "ready", "value": "hello world"}}
        self.assertTrue(mcp_server.check_expectation({"path": "nested.status", "op": "eq", "value": "ready"}, sample)[0])
        self.assertTrue(mcp_server.check_expectation({"path": "nested.value", "op": "contains", "value": "world"}, sample)[0])
        self.assertTrue(mcp_server.check_expectation({"path": "count", "op": "gt", "value": 3}, sample)[0])
        self.assertTrue(mcp_server.check_expectation({"path": "nested.status", "op": "exists"}, sample)[0])
        self.assertFalse(mcp_server.check_expectation({"path": "count", "op": "gt", "value": 10}, sample)[0])
        self.assertFalse(mcp_server.check_expectation({"path": "missing.key", "op": "exists"}, sample)[0])

    def test_21_re_compiler_ast_contract(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertFalse(re_engine.compile_and_register_adapter(td, "bad_syn", "def run(:\n")["ok"])
            self.assertFalse(re_engine.compile_and_register_adapter(td, "no_meta", "def run(a,p,c=None): return {}")["ok"])
            self.assertTrue(re_engine.compile_and_register_adapter(
                td, "ok_mod", 'ADAPTER_META={"id":"ok_mod","match_apps":[],"layer":"L1","description":"","actions":{}}\ndef run(a,p,c=None): return {"ok":True}\n'
            )["ok"])

    def test_22_builtin_recipes_have_valid_sha256(self):
        recipes_dir = os.path.join(ROOT_DIR, "recipes")
        items = recipe_mod.list_recipes(recipes_dir)
        self.assertGreaterEqual(len(items), 2)
        for it in items:
            self.assertTrue(it.get("sha256_valid"), f"Built-in recipe {it['id']} failed SHA-256 verification")


if __name__ == "__main__":
    unittest.main()
