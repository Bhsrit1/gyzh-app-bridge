#!/usr/bin/env python3
"""Headless unit tests for gyzh-app-bridge v3.0.0 (CI-safe, zero GUI dependencies)."""
import json
import os
import sys
import tempfile
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "src"))

import compact
import policy
import re_engine
import recipe as recipe_mod


class TestPolicyEngine(unittest.TestCase):
    def test_blocklist_protects_password_managers(self):
        pe = policy.PolicyEngine()
        ok, err = pe.check_tool("app_act", {"action": "click_text", "app": "Keychain Access", "match": "Login"})
        self.assertFalse(ok)
        self.assertIn("Blocked", err)

        ok2, _ = pe.check_tool("app_act", {"action": "click_text", "app": "1Password", "match": "Unlock"})
        self.assertFalse(ok2)

    def test_strict_mode_requires_allowlist(self):
        pe = policy.PolicyEngine(config_override={"mode": "strict", "allowed_apps": ["Telegram"], "blocked_apps": []})
        ok_allow, _ = pe.check_tool("app_act", {"action": "click_text", "app": "Telegram", "match": "Chats"})
        ok_deny, err = pe.check_tool("app_act", {"action": "click_text", "app": "Safari", "match": "Reload"})
        self.assertTrue(ok_allow)
        self.assertFalse(ok_deny)
        self.assertIn("strict", err)

    def test_code_compile_disabled_by_default(self):
        old = os.environ.pop("GYZH_ALLOW_CODE_COMPILE", None)
        try:
            pe = policy.PolicyEngine(config_override={"allow_code_compile": False})
            ok, err = pe.check_tool("app_compile_adapter", {"adapter_id": "demo", "code": "x=1"})
            self.assertFalse(ok)
            self.assertIn("disabled", err)
        finally:
            if old is not None:
                os.environ["GYZH_ALLOW_CODE_COMPILE"] = old

    def test_confirmation_gate_for_send_message(self):
        pe = policy.PolicyEngine()
        ok_no, err = pe.check_tool("app_adapter_call", {"adapter": "telegram", "action": "send_message", "params": {"text": "hi"}})
        ok_yes, _ = pe.check_tool("app_adapter_call", {"adapter": "telegram", "action": "send_message", "params": {"text": "hi", "confirm": True}})
        self.assertFalse(ok_no)
        self.assertIn("confirm=True", err)
        self.assertTrue(ok_yes)

    def test_rate_limiter_enforces_window(self):
        pe = policy.PolicyEngine(config_override={"max_write_actions_per_minute": 3, "blocked_apps": []})
        for _ in range(3):
            ok, _ = pe.check_tool("app_act", {"action": "click_xy", "x": 10, "y": 10})
            self.assertTrue(ok)
        ok4, err4 = pe.check_tool("app_act", {"action": "click_xy", "x": 10, "y": 10})
        self.assertFalse(ok4)
        self.assertIn("Rate limit", err4)


class TestCompactAndDiff(unittest.TestCase):
    def test_compact_cuts_payload_dramatically(self):
        items = [
            {
                "ref": f"@e{i}",
                "role": "AXButton",
                "title": f"Action Button {i}",
                "desc": "",
                "value": "",
                "compositeText": f"Action Button {i}",
                "path": f"Application(Demo)>Window>Group>Button({i})",
                "interactive": True,
                "enabled": True,
                "focused": False,
                "actions": ["AXPress", "AXShowMenu"],
                "frame": {"x": 100, "y": 20 * i, "w": 80, "h": 24, "cx": 140, "cy": 20 * i + 12},
            }
            for i in range(1, 61)
        ]
        raw = {"ok": True, "name": "Demo", "items": items}
        full_json_len = len(json.dumps(compact.pack_inspect_response("L2_AX_TREE", raw, app="Demo", compact=False, limit=60)))
        comp_json_len = len(json.dumps(compact.pack_inspect_response("L2_AX_TREE", raw, app="Demo", compact=True, limit=60)))
        reduction = 1.0 - (comp_json_len / full_json_len)
        self.assertGreater(reduction, 0.75, f"Expected >75% compression, got {reduction:.1%}")

    def test_incremental_diff_detects_added_removed_changed(self):
        store = compact.SnapshotStore()
        snap1 = {
            "ok": True,
            "name": "Demo",
            "items": [
                {"ref": "@e1", "role": "AXButton", "title": "Save", "path": "W>B1", "value": "0", "focused": False, "enabled": True},
                {"ref": "@e2", "role": "AXButton", "title": "Cancel", "path": "W>B2", "value": "", "focused": False, "enabled": True},
            ],
        }
        snap2 = {
            "ok": True,
            "name": "Demo",
            "items": [
                {"ref": "@e1", "role": "AXButton", "title": "Save", "path": "W>B1", "value": "1", "focused": True, "enabled": True},
                {"ref": "@e3", "role": "AXButton", "title": "Done", "path": "W>B3", "value": "", "focused": False, "enabled": True},
            ],
        }
        compact.pack_inspect_response("L2_AX_TREE", snap1, app="Demo", compact=True, diff=False, store=store)
        diff_res = compact.pack_inspect_response("L2_AX_TREE", snap2, app="Demo", compact=True, diff=True, store=store)
        d = diff_res["diff"]
        self.assertFalse(d["baseline"])
        self.assertEqual(d["addedCount"], 1)
        self.assertEqual(d["removedCount"], 1)
        self.assertEqual(d["changedCount"], 1)


class TestDeclarativeRecipes(unittest.TestCase):
    def test_validate_rejects_disallowed_action(self):
        ok, err = recipe_mod.validate_recipe({"id": "bad_one", "steps": [{"action": "exec_python", "code": "1+1"}]})
        self.assertFalse(ok)
        self.assertIn("disallowed", err)

    def test_save_list_and_run_with_interpolation(self):
        with tempfile.TemporaryDirectory() as td:
            rec = {
                "id": "demo_flow",
                "app": "DemoApp",
                "description": "Test recipe",
                "params": {"limit": {"type": "integer", "default": 5}},
                "steps": [{"action": "adapter", "adapter": "demo", "adapter_action": "read", "params": {"limit": "{{limit}}"}}],
            }
            saved = recipe_mod.save_recipe(td, rec)
            self.assertTrue(saved["ok"])
            self.assertEqual(len(recipe_mod.list_recipes(td)), 1)

            captured = {}
            def fake_batch(payload):
                captured.update(payload)
                return {"ok": True, "completed": 1, "total": 1, "steps": []}

            res = recipe_mod.run_recipe(td, "demo_flow", {"limit": 12}, fake_batch)
            self.assertTrue(res["ok"])
            self.assertEqual(captured["steps"][0]["params"]["limit"], 12)


class TestRECompilerValidation(unittest.TestCase):
    def test_rejects_missing_contract_or_syntax_error(self):
        with tempfile.TemporaryDirectory() as td:
            r1 = re_engine.compile_and_register_adapter(td, "bad_syn", "def run(:\n")
            self.assertFalse(r1["ok"])
            r2 = re_engine.compile_and_register_adapter(td, "missing_meta", "def run(a, p, c=None): return {}")
            self.assertFalse(r2["ok"])
            r3 = re_engine.compile_and_register_adapter(
                td,
                "good_one",
                'ADAPTER_META = {"id": "good_one", "match_apps": [], "layer": "L1", "description": "", "actions": {}}\ndef run(a, p, c=None): return {"ok": True}\n',
            )
            self.assertTrue(r3["ok"])


if __name__ == "__main__":
    unittest.main()
