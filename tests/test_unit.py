#!/usr/bin/env python3
"""
Comprehensive Headless Unit & Security Regression Suite for gyzh-app-bridge v3.3.0.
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
import subprocess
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
import router as router_mod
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

    def test_06_applescript_and_cdp_eval_disabled_by_default(self):
        pe = policy.PolicyEngine()
        ok1, err1 = pe.check_tool("app_applescript", {"script": 'return 1'})
        ok2, err2 = pe.check_tool("app_cdp_eval", {"port": 9222, "expression": "1+1"})
        self.assertFalse(ok1)
        self.assertFalse(ok2)
        self.assertIn("disabled by default", err1)
        self.assertIn("disabled by default", err2)
        pe_on = policy.PolicyEngine(config_override={"allow_applescript": True, "allow_cdp_eval": True})
        self.assertTrue(pe_on.check_tool("app_applescript", {"script": "return 1"})[0])
        self.assertTrue(pe_on.check_tool("app_cdp_eval", {"port": 9222, "expression": "1+1"})[0])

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
            self.assertEqual(all_rows[0]["params"]["text"]["redacted"], "digest_only")
            self.assertNotIn("sk-1234567890abcdef", json.dumps(all_rows[0]))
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


class TestV330RedTeamHardening(unittest.TestCase):
    def test_23_malformed_policy_json_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            pf = os.path.join(td, "policy.json")
            with open(pf, "w", encoding="utf-8") as f:
                f.write("{invalid json!!!")
            pe = policy.PolicyEngine(policy_path=pf)
            cfg = pe.load()
            self.assertEqual(cfg["mode"], "fail_closed")
            self.assertIsNotNone(cfg["_policy_error"])
            self.assertTrue(pe.export_for_worker()["failClosed"])
            ok_w, err_w = pe.check_tool("app_act", {"action": "click_xy", "app": "Finder", "x": 10, "y": 10})
            self.assertFalse(ok_w)
            self.assertIn("Fail-closed", err_w)
            # Read-only status still allowed so caller can inspect policy_error
            ok_r, _ = pe.check_tool("app_status", {})
            self.assertTrue(ok_r)

    def test_24_audit_digests_sensitive_payloads_without_plaintext(self):
        with tempfile.TemporaryDirectory() as td:
            af = os.path.join(td, "audit.jsonl")
            al = audit.AuditLog(af)
            secret_msg = "my-private-bank-otp-998877"
            al.record("app_act", {"app": "Demo", "text": secret_msg, "script": "do shell script \"whoami\""}, "allow", True, 5.0)
            with open(af, "r", encoding="utf-8") as f:
                raw_file = f.read()
            self.assertNotIn(secret_msg, raw_file)
            self.assertNotIn("whoami", raw_file)
            row = al.tail(1)[0]
            self.assertEqual(row["params"]["text"]["len"], len(secret_msg))
            self.assertEqual(len(row["params"]["text"]["sha256"]), 12)
            self.assertEqual(row["params"]["script"]["redacted"], "digest_only")

    def test_25_worker_never_retries_timed_out_write_command(self):
        fake_script = """#!/usr/bin/env python3
import json, os, sys, time
counter_file = os.environ["COUNTER_FILE"]
print(json.dumps({"ok": True, "ready": True, "version": "fake"}), flush=True)
for line in sys.stdin:
    req = json.loads(line)
    cmd = req.get("cmd")
    if cmd == "shutdown":
        print(json.dumps({"id": req["id"], "ok": True}), flush=True)
        break
    with open(counter_file, "a", encoding="utf-8") as f:
        f.write(cmd + "\\n")
    if cmd in ("click", "ping"):
        time.sleep(0.35)
    print(json.dumps({"id": req["id"], "ok": True}), flush=True)
"""
        with tempfile.TemporaryDirectory() as td:
            bin_path = os.path.join(td, "fake_slow.py")
            counter_file = os.path.join(td, "counts.txt")
            with open(bin_path, "w", encoding="utf-8") as f:
                f.write(fake_script)
            os.chmod(bin_path, os.stat(bin_path).st_mode | stat.S_IEXEC)
            old_env = os.environ.get("COUNTER_FILE")
            os.environ["COUNTER_FILE"] = counter_file
            w = worker_mod.CoreWorker(core_bin=bin_path)
            try:
                r_click = w.call("click", {"x": 10, "y": 10}, timeout=0.1)
                self.assertFalse(r_click["ok"])
                self.assertEqual(r_click.get("code"), "UNKNOWN_OUTCOME")
                r_ping = w.call("ping", {}, timeout=0.1)
                self.assertFalse(r_ping["ok"])
            finally:
                w.stop()
                if old_env is None:
                    os.environ.pop("COUNTER_FILE", None)
                else:
                    os.environ["COUNTER_FILE"] = old_env
            with open(counter_file, "r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
            self.assertEqual(lines.count("click"), 1, f"Non-idempotent click must NEVER be retried, saw {lines}")
            self.assertEqual(lines.count("ping"), 2, f"Idempotent ping should retry once, saw {lines}")

    def test_26_worker_pending_isolated_across_generations(self):
        import queue as q_mod
        w = worker_mod.CoreWorker(core_bin="/nonexistent")
        q_old = q_mod.Queue(maxsize=1)
        q_new = q_mod.Queue(maxsize=1)
        with w._pending_lock:
            w._pending[(1, 100)] = q_old
            w._pending[(2, 101)] = q_new

        class _DummyProc:
            stdout = iter([])

        w._stdout_reader(_DummyProc(), gen=1)
        # Old gen waiter gets EOF; new gen waiter remains intact!
        self.assertTrue(q_old.get_nowait().get("_eof"))
        self.assertTrue(q_new.empty())
        with w._pending_lock:
            self.assertIn((2, 101), w._pending)
            self.assertNotIn((1, 100), w._pending)

    def test_27_recipe_allowlist_and_script_switches_enforce_and_logic(self):
        with tempfile.TemporaryDirectory() as td:
            rec = {
                "id": "as_flow",
                "app": "Finder",
                "steps": [{"action": "applescript", "script": "return 1"}],
            }
            full_pol = {**policy.DEFAULT_POLICY, "allow_trusted_recipe_steps": True, "allow_applescript": True}
            saved = recipe_mod.save_recipe(td, rec, policy_cfg=full_pol, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertTrue(saved["ok"])
            sha = saved["sha256"]

            # Even if sha256 is in recipe_sha256_allowlist AND allow_trusted_recipe_steps=True,
            # allow_applescript=False MUST still reject (AND gate)!
            pol_no_as = {
                **policy.DEFAULT_POLICY,
                "allow_trusted_recipe_steps": True,
                "allow_applescript": False,
                "recipe_sha256_allowlist": [sha],
            }
            loaded, err = recipe_mod.load_recipe(td, "as_flow", policy_cfg=pol_no_as, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertIsNone(loaded)
            self.assertIn("allow_applescript=true", err)

            # Wrong allowlist hash rejected even when switches are True
            pol_bad_hash = {**full_pol, "recipe_sha256_allowlist": ["0" * 64]}
            loaded2, err2 = recipe_mod.load_recipe(td, "as_flow", policy_cfg=pol_bad_hash, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertIsNone(loaded2)
            self.assertIn("recipe_sha256_allowlist", err2)

            # Matching hash + BOTH switches True succeeds
            pol_ok = {**full_pol, "recipe_sha256_allowlist": [sha]}
            loaded3, err3 = recipe_mod.load_recipe(td, "as_flow", policy_cfg=pol_ok, is_readonly_adapter_fn=policy.is_readonly_adapter_action)
            self.assertIsNone(err3)
            self.assertIsNotNone(loaded3)

    def test_28_adapter_sha256_allowlist_blocks_tampered_or_unregistered_file(self):
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "demo.py")
            with open(fp, "w", encoding="utf-8") as f:
                f.write("ADAPTER_META = {'id': 'demo'}\n")
            sha = policy.compute_file_sha256(fp)
            pe = policy.PolicyEngine(config_override={
                "enforce_adapter_allowlist": True,
                "adapter_sha256_allowlist": {"demo": sha},
            })
            self.assertTrue(pe.check_adapter_integrity("demo", fp)[0])
            self.assertFalse(pe.check_adapter_integrity("unlisted", fp)[0])
            # Tamper with file
            with open(fp, "a", encoding="utf-8") as f:
                f.write("# tampered\n")
            ok_t, err_t = pe.check_adapter_integrity("demo", fp)
            self.assertFalse(ok_t)
            self.assertIn("SHA-256 mismatch", err_t)

    def test_29_input_lease_renew_extends_ttl(self):
        mgr = lease_mod.InputLeaseManager(default_wait_sec=0.05)
        ls = mgr.acquire(owner="long_batch", wait_sec=0.1, ttl_sec=0.45)
        try:
            time.sleep(0.25)
            self.assertTrue(mgr.renew(ls["lease_id"]))
            time.sleep(0.25)  # Total 0.50s > original 0.45s TTL, still held (~0.20s left) thanks to renew
            with self.assertRaises(lease_mod.InputLeaseError):
                mgr.acquire(owner="intruder", wait_sec=0.04)
        finally:
            mgr.release(ls["lease_id"])

    def test_30_input_lease_cross_process_flock(self):
        with tempfile.TemporaryDirectory() as td:
            lock_file = os.path.join(td, "input.lease.lock")
            holder_code = (
                "import fcntl, os, sys, time; "
                f"fd = os.open({lock_file!r}, os.O_CREAT | os.O_RDWR, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_EX); "
                "print('LOCKED', flush=True); "
                "time.sleep(0.4); "
                "fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)"
            )
            proc = subprocess.Popen([sys.executable, "-c", holder_code], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
                mgr = lease_mod.InputLeaseManager(default_wait_sec=0.08, lock_path=lock_file)
                with self.assertRaises(lease_mod.InputLeaseError) as ctx:
                    mgr.acquire(owner="peer", wait_sec=0.08)
                self.assertIn("cross-process", str(ctx.exception))
            finally:
                proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()

    def test_31_latency_router_picks_fastest_silent_interface(self):
        with tempfile.TemporaryDirectory() as td:
            sf = os.path.join(td, "channel_stats.json")
            rt = router_mod.InterfaceRouter(sf)
            # Record measured latencies: CDP 12ms vs slow AX 480ms vs foreground OCR 500ms
            rt.record("WorkBuddy AI", "L1_CDP_IPC", 12.0, True, foreground_required=False)
            rt.record("WorkBuddy AI", "L2_AX_SEMANTIC", 480.0, True, foreground_required=False)
            rt.record("WorkBuddy AI", "L3_NPU_OCR_AND_TEMPLATE", 450.0, True, foreground_required=True)
            ranked = rt.rank_channels("WorkBuddy AI", [
                {"layer": "L3_NPU_OCR_AND_TEMPLATE"},
                {"layer": "L2_AX_SEMANTIC"},
                {"layer": "L1_CDP_IPC"},
            ])
            self.assertEqual(ranked[0]["layer"], "L1_CDP_IPC")
            self.assertEqual(ranked[1]["layer"], "L2_AX_SEMANTIC")
            self.assertEqual(ranked[2]["layer"], "L3_NPU_OCR_AND_TEMPLATE")

    def test_32_latency_router_demotes_failing_channel_automatically(self):
        with tempfile.TemporaryDirectory() as td:
            rt = router_mod.InterfaceRouter(os.path.join(td, "stats.json"))
            # Fast channel fails 3 times consecutively -> demoted below reliable AX channel
            for _ in range(3):
                rt.record("FlakyApp", "L1_CDP_IPC", 10.0, False)
            rt.record("FlakyApp", "L2_AX_SEMANTIC", 120.0, True)
            ranked = rt.rank_channels("FlakyApp", [
                {"layer": "L1_CDP_IPC"},
                {"layer": "L2_AX_SEMANTIC"},
            ])
            self.assertEqual(ranked[0]["layer"], "L2_AX_SEMANTIC")

    def test_33_policy_example_adapter_hashes_match_disk(self):
        pe_path = os.path.join(ROOT_DIR, "policy.example.json")
        with open(pe_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        self.assertTrue(cfg.get("enforce_adapter_allowlist"), "policy.example.json must enforce adapter allowlist")
        allowlist = cfg.get("adapter_sha256_allowlist") or {}
        adapters_dir = os.path.join(ROOT_DIR, "adapters")
        for fn in sorted(os.listdir(adapters_dir)):
            if not fn.endswith(".py") or fn.startswith("_"):
                continue
            aid = fn[:-3]
            self.assertIn(aid, allowlist, f"Built-in adapter '{aid}' missing from policy.example.json allowlist")
            actual = policy.compute_file_sha256(os.path.join(adapters_dir, fn))
            self.assertEqual(allowlist[aid], actual, f"SHA-256 mismatch for built-in adapter '{aid}'")


if __name__ == "__main__":
    unittest.main()
