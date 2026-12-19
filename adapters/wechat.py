"""L3-Hybrid Safe Adapter: WeChat macOS 4.x (com.tencent.xinWeChat).
Zero-injection, zero-ban-risk automation for WeChat 4.x (Qt self-drawn UI):
uses Cmd+F search + onScreen NPU OCR chat-header safety guard + verified input click + focus restore.
"""
import json
import os
import subprocess
import time

ADAPTER_META = {
    "id": "wechat",
    "match_apps": ["wechat", "微信", "vx", "com.tencent.xinwechat"],
    "layer": "L3_WECHAT_SAFE_BRIDGE",
    "description": (
        "Zero-injection safe automation for macOS WeChat 4.x: open chat via Cmd+F, "
        "verify chat header via Apple NPU OCR to prevent mis-sends, send text, and restore previous window focus."
    ),
    "actions": {
        "status": "Check WeChat running state and visible main window bounds.",
        "open_chat": "Open a WeChat chat via Cmd+F and verify header with NPU OCR. Params: {chat: str}",
        "send_message": "Safely open chat, verify header, send message, and restore focus (requires confirm=True). Params: {chat: str, text: str, confirm: bool, verify?: bool, restore_focus?: bool}",
    },
}

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_BIN = os.path.join(ROOT_DIR, "native", "gyzh-mac-core")


def _core_cli(cmd: str, params: dict = None) -> dict:
    payload = json.dumps(params or {}, ensure_ascii=False)
    proc = subprocess.run([CORE_BIN, cmd, "--json", payload], capture_output=True, text=True, timeout=20)
    out = proc.stdout.strip()
    if out:
        return json.loads(out)
    return {"ok": False, "error": proc.stderr.strip() or f"core exit {proc.returncode}"}


def _verify_header(core, chat: str):
    ocr = core("ocr", {"app": "微信", "windowTitle": "微信", "filter": chat, "level": "accurate"})
    if not ocr.get("ok"):
        return False, {}, ocr
    b = ocr.get("bounds") or {}
    wx = b.get("x", 0)
    wy = b.get("y", 0)
    hits = [
        it for it in ocr.get("items", [])
        if it.get("cx", 0) > wx + 260 and it.get("cy", 0) < wy + 160
    ]
    return bool(hits), b, ocr


def run(action: str, params: dict, ctx: dict = None):
    core = (ctx or {}).get("core") or _core_cli
    params = params or {}
    t0 = time.time()

    if action == "status":
        pr = core("probe", {"app": "微信"})
        if not pr.get("ok"):
            return pr
        wins = pr.get("windows") or []
        on_screen = [w for w in wins if w.get("onScreen")]
        return {
            "ok": True,
            "layer": "L3_WECHAT_SAFE_BRIDGE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "pid": pr.get("pid"),
            "bundleId": pr.get("bundleId"),
            "visible_windows": on_screen,
            "total_windows": len(wins),
        }

    if action == "open_chat":
        chat = str(params.get("chat") or "").strip()
        if not chat:
            return {"ok": False, "error": "Missing chat name"}
        f_res = core("focus", {"app": "微信"})
        if not f_res.get("ok"):
            return f_res
        time.sleep(0.16)
        core("hotkey", {"app": "微信", "keys": "cmd+f"})
        time.sleep(0.14)
        core("type", {"app": "微信", "text": chat, "enter": False, "forcePaste": True})
        time.sleep(0.42)
        core("hotkey", {"app": "微信", "keys": "enter"})
        time.sleep(0.32)
        ok_hdr, bounds, _ = _verify_header(core, chat)
        return {
            "ok": ok_hdr,
            "layer": "L3_WECHAT_SAFE_BRIDGE",
            "foregroundRequired": True,
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "chat": chat,
            "verified_header": ok_hdr,
            "bounds": bounds,
            "error": None if ok_hdr else f"Header verification failed: '{chat}' not confirmed in right chat header",
        }

    if action == "send_message":
        if not params.get("confirm"):
            return {"ok": False, "error": "Safety guard: set confirm=True to send a WeChat message"}
        chat = str(params.get("chat") or "").strip()
        text = str(params.get("text") or "").strip()
        if not chat or not text:
            return {"ok": False, "error": "Missing chat or text"}
        restore_focus = bool(params.get("restore_focus", True))
        do_verify = bool(params.get("verify", True))

        prev = core("frontmost") if restore_focus else None
        try:
            f_res = core("focus", {"app": "微信"})
            if not f_res.get("ok"):
                return f_res
            time.sleep(0.16)

            # Fast path: check if already on target chat header before running Cmd+F
            ok_hdr, bounds, _ = _verify_header(core, chat)
            if not ok_hdr:
                core("hotkey", {"app": "微信", "keys": "cmd+f"})
                time.sleep(0.14)
                core("type", {"app": "微信", "text": chat, "enter": False, "forcePaste": True})
                time.sleep(0.42)
                core("hotkey", {"app": "微信", "keys": "enter"})
                time.sleep(0.32)
                ok_hdr, bounds, _ = _verify_header(core, chat)
                if not ok_hdr:
                    return {
                        "ok": False,
                        "layer": "L3_WECHAT_SAFE_BRIDGE",
                        "foregroundRequired": True,
                        "elapsedMs": round((time.time() - t0) * 1000, 1),
                        "error": f"Aborted send: could not verify '{chat}' in WeChat chat header",
                    }

            wx = bounds.get("x", 230)
            wy = bounds.get("y", 39)
            ww = bounds.get("w", 1105)
            wh = bounds.get("h", 857)
            clk = core("click", {"app": "微信", "x": wx + ww * 0.65, "y": wy + wh - 80, "restoreCursor": True})
            if not clk.get("ok"):
                return clk
            time.sleep(0.08)

            t_res = core("type", {"app": "微信", "text": text, "enter": True, "forcePaste": True})
            delivered = None
            if do_verify and t_res.get("ok"):
                time.sleep(0.38)
                marker = text[-8:] if len(text) >= 8 else text
                ver = core("ocr", {"app": "微信", "windowTitle": "微信", "filter": marker, "level": "fast"})
                delivered = bool(ver.get("ok") and ver.get("items"))

            return {
                "ok": bool(t_res.get("ok")),
                "layer": "L3_WECHAT_SAFE_BRIDGE",
                "foregroundRequired": True,
                "elapsedMs": round((time.time() - t0) * 1000, 1),
                "chat": chat,
                "sent": text,
                "delivered_verified": delivered,
            }
        finally:
            if restore_focus and prev and prev.get("ok") and prev.get("name"):
                time.sleep(0.05)
                core("focus", {"app": prev["name"]})

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
