#!/usr/bin/env python3
"""
gyzh-app-bridge v2.5 Full End-to-End Verification & Benchmark Suite.
Portable across any macOS machine with Apple Silicon / Intel + Xcode CLT.
Tests:
  1. MCP initialize & 13 tools/list handshake
  2. Persistent Swift Worker + permissions check
  3. L1 Native Adapters (macos_system + optional clash_verge if installed)
  4. L1 AppleScript execution
  5. L1 CDP WebSocket live JS evaluation (auto-detects active CDP ports)
  6. L2 AXUIElement semantic tree inspection (auto-picks a visible running app)
  7. L3 ScreenCaptureKit GPU zero-copy capture + Warm Apple Vision NPU OCR (2 rounds)
  8. L3 Accelerate vDSP Pyramid NCC icon template matching (crop live patch -> match back)
  9. Atomic Batch combo execution + Worker SIGKILL Crash Auto-Recovery + L4 Auto-RE Recon
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PY = os.path.join(ROOT_DIR, "src", "mcp_server.py")


class MCPClient:
    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, SERVER_PY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.seq = 0

    def req(self, method, params=None):
        self.seq += 1
        t0 = time.time()
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        dt = (time.time() - t0) * 1000
        if not line:
            raise RuntimeError(f"Server closed stdout on {method}; stderr={self.proc.stderr.read()}")
        return json.loads(line), dt

    def call_tool(self, name, arguments=None):
        msg, dt = self.req("tools/call", {"name": name, "arguments": arguments or {}})
        txt = msg["result"]["content"][0]["text"]
        return json.loads(txt), dt

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def crop_png_patch(src_png, dst_png, x, y, w, h):
    """Crop a small template patch using macOS built-in sips (zero dependencies)."""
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
    cli = MCPClient()
    try:
        # 1. Initialize & tools/list
        init_res, dt_init = cli.req("initialize")
        tools_res, dt_tools = cli.req("tools/list")
        tool_names = [t["name"] for t in tools_res["result"]["tools"]]
        print(f"[1/9] Handshake v{init_res['result']['serverInfo']['version']} | {len(tool_names)} tools ({dt_init:.1f}ms / {dt_tools:.1f}ms)")
        assert len(tool_names) == 13, f"Expected 13 tools, got {len(tool_names)}"

        # 2. Status & permissions
        st, dt = cli.call_tool("app_status")
        perms = st["permissions"]
        worker_pid_1 = st["worker"]["pid"]
        target_app = pick_visible_app(st.get("running_apps", []))
        print(f"[2/9] Status ok={st['ok']} | worker_pid={worker_pid_1} | AX={perms['accessibility']} SR={perms['screenRecording']} | target={target_app} ({dt:.1f}ms)")
        assert st["ok"]

        # 3. L1 Adapter (macos_system battery always available; clash_verge optional)
        bat, dt = cli.call_tool("app_adapter_call", {"adapter": "macos_system", "action": "battery"})
        print(f"[3/9] L1 Adapter macos_system.battery ok={bat['ok']} ({dt:.1f}ms)")
        assert bat["ok"]

        # 4. L1 AppleScript
        as_res, dt = cli.call_tool("app_applescript", {"script": 'tell application "System Events" to get name of first process whose frontmost is true'})
        print(f"[4/9] L1 AppleScript ok={as_res['ok']} | frontmost={as_res.get('stdout')} ({dt:.1f}ms)")
        assert as_res["ok"] and as_res.get("stdout")

        # 5. L1 CDP Probe + Live WebSocket JS Eval
        cdp_p, dt_p = cli.call_tool("app_cdp_probe")
        endpoints = cdp_p.get("endpoints", [])
        if endpoints:
            ep = endpoints[0]
            ev, dt_ev = cli.call_tool("app_cdp_eval", {"port": ep["port"], "expression": "JSON.stringify({sum: 21+21})"})
            print(f"[5/9] L1 CDP WebSocket port={ep['port']} ok={ev['ok']} | val={ev.get('value')} ({dt_ev:.1f}ms)")
            assert ev["ok"]
        else:
            print(f"[5/9] L1 CDP Probe ok=True | no active CDP ports right now ({dt_p:.1f}ms)")

        # 6. L2 AXUIElement tree
        if perms["accessibility"] and target_app:
            ax, dt = cli.call_tool("app_inspect", {"app": target_app, "mode": "ax", "depth": 5, "max": 30})
            print(f"[6/9] L2 AX Tree ({target_app}) ok={ax['ok']} | nodes={ax['data'].get('count')} ({dt:.1f}ms)")
            assert ax["ok"] and ax["data"].get("count", 0) > 0
        else:
            print("[6/9] L2 AX Tree skipped (grant Accessibility permission to enable)")

        # 7. L3 ScreenCaptureKit + Warm NPU OCR (2 consecutive rounds)
        sample_text = None
        if perms["screenRecording"] and target_app:
            ocr1, dt1 = cli.call_tool("app_inspect", {"app": target_app, "mode": "ocr", "level": "accurate"})
            ocr2, dt2 = cli.call_tool("app_inspect", {"app": target_app, "mode": "ocr", "level": "accurate"})
            d1, d2 = ocr1["data"], ocr2["data"]
            print(f"[7/9] L3 NPU OCR ({target_app}) | R1={dt1:.1f}ms (cnt={d1.get('count')}) | R2(WARM)={dt2:.1f}ms (cap={d2.get('captureMs')}ms ocr={d2.get('ocrMs')}ms cnt={d2.get('count')} method={d2.get('captureMethod')})")
            assert ocr1["ok"] and ocr2["ok"] and d2.get("count", 0) > 0
            for it in d2.get("items", []):
                if len(it.get("text", "").strip()) >= 2:
                    sample_text = it["text"].strip()
                    break
        else:
            print("[7/9] L3 NPU OCR skipped (grant Screen Recording permission to enable)")

        # 8. L3 Accelerate vDSP Pyramid NCC Template Matching
        if perms["screenRecording"] and target_app:
            with tempfile.TemporaryDirectory(prefix="gyzh_tpl_") as td:
                full_png = os.path.join(td, "win.png")
                tpl_png = os.path.join(td, "tpl.png")
                cap_res, _ = cli.call_tool("app_inspect", {"app": target_app, "mode": "capture", "save_path": full_png})
                assert cap_res["ok"]
                crop_png_patch(full_png, tpl_png, 80, 120, 64, 48)
                fm, dt_fm = cli.call_tool("app_find_image", {"app": target_app, "template_path": tpl_png, "threshold": 0.90})
                fdata = fm["data"]
                print(f"[8/9] L3 Accelerate Template Match ok={fm['ok']} | score={fdata.get('score')} pos=({fdata.get('cx')},{fdata.get('cy')}) ({fdata.get('elapsedMs')}ms / rpc={dt_fm:.1f}ms)")
                assert fm["ok"] and fdata.get("score", 0) >= 0.95
        else:
            print("[8/9] L3 Template Match skipped (Screen Recording permission required)")

        # 9. Atomic Batch Combo + L4 Auto-RE Recon + SIGKILL Crash Auto-Recovery
        steps = [
            {"action": "adapter", "adapter": "macos_system", "adapter_action": "battery"},
            {"action": "applescript", "script": "return 100 + 23"},
            {"action": "sleep_ms", "ms": 20},
        ]
        if sample_text and target_app:
            steps.append({"action": "wait_for", "match": sample_text, "mode": "ocr", "timeout_ms": 3000})
        batch, _ = cli.call_tool("app_batch", {"app": target_app, "steps": steps})
        print(f"[9a/9] Batch Combo ok={batch['ok']} | {batch['completed']}/{batch['total']} steps ({batch['elapsedMs']}ms)")
        assert batch["ok"] and batch["completed"] == len(steps)

        if target_app:
            re_res, dt_re = cli.call_tool("app_reverse_analyze", {"app": target_app, "deep": False})
            print(f"[9b/9] L4 Auto-RE Recon ({target_app}) ok={re_res['ok']} | best={re_res.get('best_vector', {}).get('layer')} ({dt_re:.1f}ms)")
            assert re_res["ok"]

        os.kill(worker_pid_1, signal.SIGKILL)
        time.sleep(0.1)
        st2, dt_rec = cli.call_tool("app_status")
        worker_pid_2 = st2["worker"]["pid"]
        print(f"[9c/9] Crash Auto-Recovery ok={st2['ok']} | old_pid={worker_pid_1} -> new_pid={worker_pid_2} ({dt_rec:.1f}ms)")
        assert st2["ok"] and worker_pid_2 != worker_pid_1

        print("\nALL 9/9 V2.5 FOUNDATION TESTS PASSED!")
    except Exception as e:
        print(f"\nTEST FAILED: {e}")
        sys.exit(1)
    finally:
        cli.close()


if __name__ == "__main__":
    main()
