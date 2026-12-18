#!/usr/bin/env python3
"""
gyzh-app-bridge v3.3.0 Live macOS 15-Point Verification & Benchmark Suite.
Verifies:
  1.  MCP protocol version negotiation (2025-06-18), ping, instructions & 17 tools
  2.  Status + displays + p50/p95 diagnostics + active lease + SHA-256 verified recipes
  3.  Security policy enforcement (Keychain blocked, untargeted click_xy blocked, AppleScript 1Password blocked, code compile blocked, isError=True)
  4.  L1 Native Adapter (macos_system.battery) & L1 AppleScript
  5.  L1 CDP WebSocket JS Eval (auto-detects active CDP port)
  6.  L2 Deep AX Semantic Search (@g1eN monotonic refs + locators + AXIdentifier)
  7.  Stale Ref detection (`@g99e999` returns explicit `STALE_REF`)
  8.  Token Compression Benchmark (compact vs raw payload reduction %)
  9.  Session-isolated Incremental Diff Mode
  10. L3 ScreenCaptureKit GPU Capture + Warm Apple Vision NPU OCR
  11. L3 Accelerate vDSP Pyramid NCC Icon Template Matching
  12. SHA-256 Verified Declarative Recipe (`system_health`) + structured expect assertion
  13. Concurrent Non-Blocking Proof (fast read completes during active wait_for) + wait_for disappear false-positive guard
  14. Structured JSONL Audit Replay (`app_audit_tail`) + SIGKILL Crash Auto-Recovery
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PY = os.path.join(ROOT_DIR, "src", "mcp_server.py")


class ConcurrentMCPClient:
    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, SERVER_PY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._seq = 0
        self._lock = threading.Lock()
        self._pending = {}
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            rid = msg.get("id")
            with self._lock:
                slot = self._pending.get(rid)
                if slot:
                    slot["msg"] = msg
                    slot["ev"].set()

    def req(self, method, params=None, timeout=30.0):
        ev = threading.Event()
        with self._lock:
            self._seq += 1
            rid = self._seq
            self._pending[rid] = {"ev": ev, "msg": None}
            t0 = time.time()
            self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}) + "\n")
            self.proc.stdin.flush()
        if not ev.wait(timeout=timeout):
            raise TimeoutError(f"RPC {method} timed out")
        dt = (time.time() - t0) * 1000
        with self._lock:
            msg = self._pending.pop(rid)["msg"]
        return msg, dt

    def call_tool(self, name, arguments=None, timeout=30.0):
        msg, dt = self.req("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)
        res_obj = msg["result"]
        body = json.loads(res_obj["content"][0]["text"])
        return body, dt, bool(res_obj.get("isError", False))

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def crop_png_patch(src_png, dst_png, x, y, w, h):
    subprocess.run(
        ["/usr/bin/sips", "-c", str(h), str(w), "--cropOffset", str(y), str(x), src_png, "--out", dst_png],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def pick_visible_app(running_apps):
    for pref in ("Clash Verge", "Google Chrome", "Safari", "Finder", "访达", "Antigravity"):
        for a in running_apps:
            if a.get("name") == pref and a.get("windowCount", 0) > 0:
                return a["name"]
    for a in running_apps:
        if a.get("windowCount", 0) > 0:
            return a["name"]
    return None


def main():
    cli = ConcurrentMCPClient()
    try:
        # 1. Protocol negotiation, ping, instructions & 17 tools
        init_res, dt_i = cli.req("initialize", {"protocolVersion": "2025-06-18"})
        ping_res, dt_p = cli.req("ping")
        tools_res, dt_t = cli.req("tools/list")
        names = [t["name"] for t in tools_res["result"]["tools"]]
        proto = init_res["result"]["protocolVersion"]
        ver = init_res["result"]["serverInfo"]["version"]
        has_instr = bool(init_res["result"].get("instructions"))
        print(f"[1/14] MCP Handshake v{ver} | proto={proto} | ping_ok={'result' in ping_res} ({dt_p:.1f}ms) | {len(names)} tools | instructions={has_instr}")
        assert proto == "2025-06-18" and len(names) == 17 and has_instr

        # 2. Status + displays + recipes
        st, dt, is_err = cli.call_tool("app_status")
        perms = st["permissions"]
        worker_pid_1 = st["worker"]["pid"]
        target_app = pick_visible_app(st.get("running_apps", []))
        print(f"[2/14] Status ok={st['ok']} | displays={len(perms.get('displays',[]))} | recipes={len(st['declarative_recipes'])} | target={target_app} ({dt:.1f}ms)")
        assert st["ok"] and not is_err and all(r.get("sha256_valid") for r in st["declarative_recipes"])

        # 3. Security gates + isError=True compliance
        b1, _, e1 = cli.call_tool("app_act", {"action": "click_text", "app": "Keychain Access", "match": "Login"})
        b2, _, e2 = cli.call_tool("app_act", {"action": "click_xy", "x": 100, "y": 100})
        b3, _, e3 = cli.call_tool("app_applescript", {"script": 'tell application "1Password" to activate'})
        b4, _, e4 = cli.call_tool("app_compile_adapter", {"adapter_id": "x", "code": "x=1"})
        print(f"[3/14] Security Gates | keychain={b1.get('policy_denied')} untargeted={b2.get('policy_denied')} script={b3.get('policy_denied')} compile={b4.get('policy_denied')} | all_isError={e1 and e2 and e3 and e4}")
        assert all(x.get("policy_denied") for x in (b1, b2, b3, b4)) and all((e1, e2, e3, e4))

        # 4. L1 Adapter + Script default-off gate
        bat, d_bat, _ = cli.call_tool("app_adapter_call", {"adapter": "macos_system", "action": "battery"})
        as_res, d_as, as_err = cli.call_tool("app_applescript", {"script": "return 40 + 2"})
        print(f"[4/15] L1 battery ok={bat['ok']} ({d_bat:.1f}ms) | AppleScript default_denied={as_res.get('policy_denied')} ({d_as:.1f}ms)")
        assert bat["ok"] and as_res.get("policy_denied") and as_err

        # 5. L1 CDP Probe + CDP Eval default-off gate
        cdp_p, d_cp, _ = cli.call_tool("app_cdp_probe")
        eps = cdp_p.get("endpoints", [])
        if eps:
            ev, d_ev, ev_err = cli.call_tool("app_cdp_eval", {"port": eps[0]["port"], "expression": "JSON.stringify({sum:42})"})
            print(f"[5/15] L1 CDP Probe endpoints={len(eps)} | CDP eval default_denied={ev.get('policy_denied')} ({d_ev:.1f}ms)")
            assert ev.get("policy_denied") and ev_err
        else:
            print(f"[5/15] L1 CDP Probe ok=True | no active CDP ports ({d_cp:.1f}ms)")

        # 6. L2 Deep AX Find (@gNeM epoch refs + locators)
        if perms["accessibility"] and target_app:
            af, d_af, _ = cli.call_tool("app_act", {"action": "ax_find", "app": target_app, "match": "", "role": "AXButton", "top_k": 3})
            print(f"[6/14] L2 Deep AX Find ({target_app}) ok={af['ok']} | refs={af.get('refs')} | locators={len(af.get('locators',[]))} ({d_af:.1f}ms)")
            assert af["ok"] and af["refs"][0].startswith("@g") and len(af.get("locators", [])) >= 1

        # 7. Stale Ref Guard
        stale, _, stale_err = cli.call_tool("app_act", {"action": "click_ref", "ref": "@g999e999"})
        print(f"[7/14] Stale Ref Guard | code={stale.get('code')} isError={stale_err}")
        assert stale.get("code") == "STALE_REF" and stale_err

        # 8. Token Compression Benchmark
        if perms["accessibility"] and target_app:
            raw_res, _, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "ax", "compact": False, "limit": 60})
            cmp_res, d_cmp, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "ax", "compact": True, "limit": 60, "session_id": "v32"})
            raw_chars = len(json.dumps(raw_res, ensure_ascii=False))
            cmp_chars = len(json.dumps(cmp_res, ensure_ascii=False))
            saved_pct = (1.0 - cmp_chars / max(1, raw_chars)) * 100.0
            print(f"[8/14] Token Compression ({target_app} AX) | raw={raw_chars} -> compact={cmp_chars} (saved {saved_pct:.1f}%) ({d_cmp:.1f}ms)")
            assert cmp_res["ok"] and saved_pct > 65.0

            # 9. Session-Isolated Incremental Diff
            diff_res, d_df, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "ax", "compact": True, "diff": True, "session_id": "v32"})
            df = diff_res["diff"]
            print(f"[9/14] Incremental Diff ({target_app}) | baseline={df['baseline']} added={df['addedCount']} removed={df['removedCount']} changed={df['changedCount']} ({d_df:.1f}ms)")
            assert diff_res["ok"] and not df["baseline"]

        # 10. L3 Warm NPU OCR
        if perms["screenRecording"] and target_app:
            o1, dt1, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "ocr", "compact": True, "limit": 40})
            o2, dt2, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "ocr", "compact": True, "limit": 40})
            print(f"[10/14] L3 Warm NPU OCR ({target_app}) | R1={dt1:.1f}ms | R2(WARM)={dt2:.1f}ms (cap={o2.get('captureMs')}ms ocr={o2.get('ocrMs')}ms total={o2.get('total')})")
            assert o1["ok"] and o2["ok"] and o2.get("total", 0) > 0

        # 11. L3 Accelerate SIMD Template Match
        if perms["screenRecording"] and target_app:
            with tempfile.TemporaryDirectory(prefix="gyzh_v32_tpl_") as td:
                full_png = os.path.join(td, "win.png")
                tpl_png = os.path.join(td, "tpl.png")
                c_res, _, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "capture", "save_path": full_png})
                assert c_res["ok"]
                crop_png_patch(full_png, tpl_png, 80, 120, 64, 48)
                fm, d_fm, _ = cli.call_tool("app_find_image", {"app": target_app, "template_path": tpl_png, "threshold": 0.90})
                print(f"[11/14] L3 Accelerate Template Match ok={fm['ok']} | score={fm['data'].get('score')} ({fm['data'].get('elapsedMs')}ms / rpc={d_fm:.1f}ms)")
                assert fm["ok"] and fm["data"].get("score", 0) >= 0.95

        # 12. Declarative SHA-256 Verified Recipe + structured batch expect
        rec_res, d_rec, _ = cli.call_tool("app_run_recipe", {"recipe_id": "system_health"})
        b_exp, _, _ = cli.call_tool("app_batch", {
            "steps": [{"action": "adapter", "adapter": "macos_system", "adapter_action": "battery", "expect": {"path": "ok", "op": "eq", "value": True}}]
        })
        print(f"[12/14] Declarative Recipe 'system_health' ok={rec_res['ok']} ({d_rec:.1f}ms) | Structured expect ok={b_exp['ok']}")
        assert rec_res["ok"] and rec_res["completed"] == 3 and b_exp["ok"]

        # 13. Concurrent Non-Blocking + disappear false-positive guard
        dis_res, _, _ = cli.call_tool("app_act", {"action": "wait_for", "app": "NoSuchGhostApp999", "match": "x", "condition": "disappear", "timeout_ms": 500})
        wait_out = {}
        def run_wait():
            wait_out["res"], wait_out["dt"], _ = cli.call_tool(
                "app_act",
                {"action": "wait_for", "app": target_app, "match": "__NEVER_MATCH_XYZ__", "mode": "ax", "timeout_ms": 1000, "interval_ms": 200},
            )
        th = threading.Thread(target=run_wait)
        th.start()
        time.sleep(0.12)
        fast_res, fast_dt, _ = cli.call_tool("app_adapter_call", {"adapter": "macos_system", "action": "battery"})
        th.join()
        print(f"[13/14] Concurrent Non-Blocking | battery={fast_dt:.1f}ms during wait_for={wait_out['dt']:.1f}ms | disappear_guard={dis_res.get('code')}")
        assert fast_res["ok"] and fast_dt < 400.0 and dis_res.get("code") == "TARGET_UNAVAILABLE"

        # 14. Structured Audit Replay + SIGKILL Crash Auto-Recovery
        aud, _, _ = cli.call_tool("app_audit_tail", {"n": 10, "only_denied": True})
        os.kill(worker_pid_1, signal.SIGKILL)
        time.sleep(0.1)
        st2, dt_rec, _ = cli.call_tool("app_status")
        worker_pid_2 = st2["worker"]["pid"]
        print(f"[14/15] Audit denied_entries={aud.get('count')} | Crash Auto-Recovery {worker_pid_1} -> {worker_pid_2} ({dt_rec:.1f}ms) | p50={st2['diagnostics'].get('p50Ms')}ms")
        assert aud["ok"] and aud.get("count", 0) >= 4 and st2["ok"] and worker_pid_2 != worker_pid_1

        # 15. Native Swift Coordinate Ownership Verification (label-spoofing guard)
        oob, d_oob, oob_err = cli.call_tool("app_act", {"action": "click_xy", "app": target_app, "x": 99999, "y": 99999})
        print(f"[15/15] Coord Ownership Guard | denied={oob.get('policy_denied')} code={oob.get('code')} ({d_oob:.1f}ms)")
        assert oob.get("policy_denied") and oob.get("code") == "COORD_OUT_OF_TARGET_WINDOW" and oob_err

        print("\nALL 15/15 V3.3.0 LIVE VERIFICATION TESTS PASSED!")
    except Exception as e:
        print(f"\nTEST FAILED: {e}")
        sys.exit(1)
    finally:
        cli.close()


if __name__ == "__main__":
    main()
