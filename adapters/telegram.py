"""L1/L2 Hybrid Adapter: Telegram macOS (ru.keepcoder.Telegram).
Zero-screenshot, zero-mouse-hijack background control via native AXUIElement + tg:// URL Scheme.
"""
import json
import os
import re
import subprocess
import time
import urllib.parse

ADAPTER_META = {
    "id": "telegram",
    "match_apps": ["telegram", "电报", "tg", "ru.keepcoder.telegram"],
    "layer": "L1_TG_NATIVE_BRIDGE",
    "description": "Millisecond background control of macOS Telegram: read chats/unread/messages silently without moving mouse, switch chats via AXPress or tg:// scheme, draft/send messages.",
    "actions": {
        "status": "Get Telegram status, current open chat, folders, and unread summary.",
        "list_chats": "List chats with unread counts. Params: {unread_only?: bool, limit?: int, filter?: str}",
        "list_folders": "List chat folders and current active folder.",
        "open_chat": "Open a chat silently by name (AXPress) or @username (tg://resolve). Params: {chat?: str, username?: str}",
        "read_messages": "Read recent messages from current chat (or switch to `chat` first). Params: {chat?: str, limit?: int}",
        "draft_message": "Write text into current message box via AXSetValue without sending. Params: {text: str, chat?: str}",
        "send_message": "Send a message to current or specified chat (requires confirm=True). Params: {text: str, chat?: str, confirm: bool}",
    },
}

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_BIN = os.path.join(ROOT_DIR, "native", "gyzh-mac-core")
TIME_RE = re.compile(r"([A-Z][a-z]{2}\s+\d{1,2},\s+\d{4}\s+at\s+\d{1,2}:\d{2}|\d{1,2}:\d{2})$")


def _core_cli(cmd: str, params: dict = None) -> dict:
    payload = json.dumps(params or {}, ensure_ascii=False)
    proc = subprocess.run([CORE_BIN, cmd, "--json", payload], capture_output=True, text=True, timeout=15)
    out = proc.stdout.strip()
    if out:
        return json.loads(out)
    return {"ok": False, "error": proc.stderr.strip() or f"core exit {proc.returncode}"}


_CORE_FN = _core_cli


def _core(cmd: str, params: dict = None) -> dict:
    return _CORE_FN(cmd, params or {})


def _parse_chat_desc(desc: str):
    """Parse 'Chat Name, 123' -> ('Chat Name', 123) or ('Chat Name', 0)."""
    m = re.match(r"^(.*),\s*(\d+)$", desc.strip())
    if m:
        return m.group(1).strip(), int(m.group(2))
    return desc.strip(), 0


def _split_pane_x(items):
    """Find x boundary separating left chat list from right message pane."""
    win = next((it for it in items if it.get("role") == "AXWindow"), None)
    if win and isinstance(win.get("frame"), dict):
        wx = win["frame"].get("x", 0)
        return wx + 295.0
    return 595.0


def _get_tree(max_items=350, max_val_len=1500):
    return _core("ax-tree", {"app": "Telegram", "depth": 8, "max": max_items, "maxValLen": max_val_len})


def _extract_structure(tree: dict):
    items = tree.get("items", [])
    split_x = _split_pane_x(items)
    win = next((it for it in items if it.get("role") == "AXWindow"), {})
    win_title = win.get("title", "")

    folders = []
    chats = []
    current_chat = {"name": "", "status": ""}
    messages = []

    skip_left = {"Chats", "Compose", "Scroll Up", "Add your birthday! 🎂", ""}
    skip_right_btn = {"Call", "Search", "More", "Options", "Translate to English", ""}

    for it in items:
        role = it.get("role", "")
        depth = it.get("depth", 0)
        desc = (it.get("desc") or "").strip()
        val = (it.get("value") or "").strip()
        frame = it.get("frame") or {}
        fx = frame.get("x", 0)
        fy = frame.get("y", 0)
        fw = frame.get("w", 0)
        actions = it.get("actions") or []

        # Chat folders (depth 3 AXRadioButton on left)
        if role == "AXRadioButton" and depth == 3 and fx < split_x and desc:
            folders.append({"name": desc, "selected": val == "1"})
            continue

        # Left chat list rows (depth 3 AXButton with AXPress on left pane)
        if role == "AXButton" and depth == 3 and "AXPress" in actions and fx < split_x:
            if desc in skip_left or desc.startswith("Add your birthday"):
                continue
            cname, unread = _parse_chat_desc(desc)
            if cname:
                chats.append({"name": cname, "unread": unread, "visible": fw > 0})
            continue

        # Right pane header (current active chat name & online/member count)
        if role == "AXButton" and depth == 3 and fx >= split_x and fx < split_x + 220 and desc not in skip_right_btn:
            if not current_chat["name"]:
                current_chat = {"name": desc, "status": val}
            continue

        # Right pane messages (depth 3 AXGroup with non-empty value)
        if role == "AXGroup" and depth == 3 and fx >= split_x and val:
            lines = [ln.strip() for ln in val.splitlines() if ln.strip()]
            seen = False
            msg_time = ""
            if lines and ("Seen by" in lines[-1] or "Sent" == lines[-1]):
                seen = "Seen by" in lines[-1]
                lines.pop()
            if lines and TIME_RE.search(lines[-1]):
                msg_time = lines.pop()
            body = "\n".join(lines).strip()
            messages.append({
                "sender": "Me" if desc.startswith("Your ") else desc,
                "kind": "media" if desc in ("Your photo", "Photo", "Sticker", "Voice message") and not body else "text",
                "text": body or f"[{desc}]",
                "time": msg_time,
                "seen": seen,
            })

    return {
        "window_title": win_title,
        "current_chat": current_chat,
        "folders": folders,
        "chats": chats,
        "messages": messages,
    }


def _open_chat(chat: str = "", username: str = "") -> dict:
    if username:
        uname = username.lstrip("@").strip()
        url = uname if uname.startswith("tg://") else f"tg://resolve?domain={urllib.parse.quote(uname)}"
        subprocess.run(["/usr/bin/open", url], check=True)
        time.sleep(0.35)
        return {"ok": True, "layer": "L1_TG_URL_SCHEME", "opened": url}
    if chat:
        res = _core("ax-press", {"app": "Telegram", "match": chat, "role": "AXButton"})
        if res.get("ok"):
            time.sleep(0.18)
            return {"ok": True, "layer": "L2_AX_PRESS_SILENT", "opened": chat, "detail": res}
        return {"ok": False, "error": f"Chat '{chat}' not found in loaded chat list; pass username='@...' to open directly via tg://"}
    return {"ok": False, "error": "Provide chat or username"}


def run(action: str, params: dict, ctx: dict = None):
    global _CORE_FN
    _CORE_FN = (ctx or {}).get("core") or _core_cli
    t0 = time.time()
    if action == "status":
        tree = _get_tree(max_items=200, max_val_len=200)
        if not tree.get("ok"):
            return tree
        s = _extract_structure(tree)
        unread_chats = [c for c in s["chats"] if c["unread"] > 0]
        return {
            "ok": True,
            "layer": "L1_TG_NATIVE_BRIDGE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "account_window": s["window_title"],
            "current_chat": s["current_chat"],
            "folders": s["folders"],
            "loaded_chats": len(s["chats"]),
            "unread_chats_count": len(unread_chats),
            "total_unread_messages": sum(c["unread"] for c in unread_chats),
        }

    if action == "list_folders":
        tree = _get_tree(max_items=80, max_val_len=120)
        if not tree.get("ok"):
            return tree
        s = _extract_structure(tree)
        return {"ok": True, "layer": "L1_TG_NATIVE_BRIDGE", "elapsedMs": round((time.time() - t0) * 1000, 1), "folders": s["folders"]}

    if action == "list_chats":
        tree = _get_tree(max_items=260, max_val_len=120)
        if not tree.get("ok"):
            return tree
        s = _extract_structure(tree)
        chats = s["chats"]
        if params.get("unread_only"):
            chats = [c for c in chats if c["unread"] > 0]
        flt = (params.get("filter") or "").lower()
        if flt:
            chats = [c for c in chats if flt in c["name"].lower()]
        limit = int(params.get("limit", 30))
        return {
            "ok": True,
            "layer": "L1_TG_NATIVE_BRIDGE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "total": len(chats),
            "chats": chats[:limit],
        }

    if action == "open_chat":
        return _open_chat(chat=params.get("chat", ""), username=params.get("username", ""))

    if action == "read_messages":
        if params.get("chat") or params.get("username"):
            op = _open_chat(chat=params.get("chat", ""), username=params.get("username", ""))
            if not op.get("ok"):
                return op
        tree = _get_tree(max_items=400, max_val_len=2000)
        if not tree.get("ok"):
            return tree
        s = _extract_structure(tree)
        limit = int(params.get("limit", 15))
        msgs = s["messages"][-limit:] if limit > 0 else s["messages"]
        return {
            "ok": True,
            "layer": "L1_TG_NATIVE_BRIDGE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "chat": s["current_chat"],
            "count": len(msgs),
            "messages": msgs,
        }

    if action == "draft_message":
        text = str(params.get("text", ""))
        if not text:
            return {"ok": False, "error": "Missing text"}
        if params.get("chat") or params.get("username"):
            op = _open_chat(chat=params.get("chat", ""), username=params.get("username", ""))
            if not op.get("ok"):
                return op
        res = _core("ax-set-value", {"app": "Telegram", "match": "Write a message", "role": "AXTextArea", "text": text, "enter": False})
        return {"ok": res.get("ok", False), "layer": "L1_TG_NATIVE_BRIDGE", "drafted": text, "detail": res}

    if action == "send_message":
        if not params.get("confirm"):
            return {"ok": False, "error": "Safety guard: set confirm=True to actually send a Telegram message"}
        text = str(params.get("text", ""))
        if not text:
            return {"ok": False, "error": "Missing text"}
        if params.get("chat") or params.get("username"):
            op = _open_chat(chat=params.get("chat", ""), username=params.get("username", ""))
            if not op.get("ok"):
                return op
        res = _core("ax-set-value", {"app": "Telegram", "match": "Write a message", "role": "AXTextArea", "text": text, "enter": False})
        if not res.get("ok"):
            return res
        time.sleep(0.12)
        # Prefer pure background AXPress on the Send button (zero focus hijack, zero mouse)
        btn_search = _core("ax-find", {"app": "Telegram", "match": "Send", "role": "AXButton", "topK": 5})
        send_ref = None
        for c in btn_search.get("candidates", []):
            label = (c.get("desc") or c.get("title") or "").strip().lower()
            if label in ("send", "send message"):
                send_ref = c.get("ref")
                break
        if send_ref:
            press = _core("ax-act-ref", {"ref": send_ref, "op": "press", "verify": False})
            return {
                "ok": press.get("ok", False),
                "layer": "L2_AX_SEMANTIC",
                "foregroundRequired": False,
                "elapsedMs": round((time.time() - t0) * 1000, 1),
                "sent": text,
                "method": "AXPress_Send_Background",
            }
        # Fallback if Send button isn't exposed: focus -> enter -> restore
        prev = _core("frontmost")
        _core("focus", {"app": "Telegram"})
        time.sleep(0.06)
        hk = _core("hotkey", {"app": "Telegram", "keys": "enter"})
        if prev.get("ok") and prev.get("name"):
            time.sleep(0.04)
            _core("focus", {"app": prev["name"]})
        return {
            "ok": hk.get("ok", False),
            "layer": "L2_AX_SEMANTIC",
            "foregroundRequired": True,
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "sent": text,
            "method": "Focus_Enter_Fallback",
        }

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
