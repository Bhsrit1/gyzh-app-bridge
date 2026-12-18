"""L1 Adapter: macOS System Hub (Clipboard, Notifications, Finder, Notes, Battery, Volume).
Zero external dependencies, zero mouse interference, instant native execution.
"""
import json
import os
import subprocess
import time

ADAPTER_META = {
    "id": "macos_system",
    "match_apps": ["finder", "访达", "notes", "备忘录", "reminders", "提醒事项", "system", "macos"],
    "layer": "L1_MACOS_NATIVE",
    "description": "Millisecond background macOS system hub: clipboard get/set, native system notifications with sound, Finder path/selection/reveal, Notes, Battery/Volume status.",
    "actions": {
        "clipboard_get": "Read current clipboard text.",
        "clipboard_set": "Write text to clipboard. Params: {text: str}",
        "notify": "Push macOS native notification banner with optional sound. Params: {title: str, message: str, subtitle?: str, sound?: str}",
        "open_target": "Open a URL, app, or file/folder path (optional reveal=True in Finder). Params: {target: str, reveal?: bool}",
        "finder_state": "Get current Finder front window folder path and selected files.",
        "notes_list": "List recent Apple Notes titles. Params: {limit?: int}",
        "notes_create": "Create a new Apple Note. Params: {title: str, body: str, folder?: str}",
        "battery": "Get Mac battery percentage and charging state.",
        "volume_get": "Get current macOS output volume and mute state.",
    },
}


def _osascript(script: str, timeout: float = 8.0):
    proc = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=timeout)
    return proc.returncode == 0, proc.stdout.strip(), proc.stderr.strip()


def _as_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def run(action: str, params: dict, ctx: dict = None):
    t0 = time.time()

    if action == "clipboard_get":
        proc = subprocess.run(["/usr/bin/pbpaste"], capture_output=True, text=True, timeout=3)
        return {
            "ok": proc.returncode == 0,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "length": len(proc.stdout),
            "text": proc.stdout,
        }

    if action == "clipboard_set":
        text = str(params.get("text", ""))
        proc = subprocess.run(["/usr/bin/pbcopy"], input=text, text=True, capture_output=True, timeout=3)
        return {
            "ok": proc.returncode == 0,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "length": len(text),
        }

    if action == "notify":
        title = _as_escape(str(params.get("title", "gyzh-app-bridge")))
        msg = _as_escape(str(params.get("message", "")))
        subtitle = _as_escape(str(params.get("subtitle", "")))
        sound = _as_escape(str(params.get("sound", "Glass")))
        parts = [f'display notification "{msg}" with title "{title}"']
        if subtitle:
            parts.append(f'subtitle "{subtitle}"')
        if sound and sound.lower() != "none":
            parts.append(f'sound name "{sound}"')
        ok, out, err = _osascript(" ".join(parts))
        return {"ok": ok, "layer": "L1_MACOS_NATIVE", "elapsedMs": round((time.time() - t0) * 1000, 1), "stderr": err}

    if action == "open_target":
        target = str(params.get("target", ""))
        if not target:
            return {"ok": False, "error": "Missing target"}
        cmd = ["/usr/bin/open", "-R", target] if params.get("reveal") else ["/usr/bin/open", target]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return {"ok": proc.returncode == 0, "layer": "L1_MACOS_NATIVE", "target": target, "stderr": proc.stderr.strip()}

    if action == "finder_state":
        script = '''
tell application "Finder"
    set curFolder to ""
    if (count of Finder windows) > 0 then
        try
            set curFolder to POSIX path of (target of front Finder window as alias)
        end try
    end if
    set selList to {}
    try
        repeat with f in (selection as list)
            set end of selList to POSIX path of (f as alias)
        end repeat
    end try
    set AppleScript's text item delimiters to linefeed
    return curFolder & "|||" & (selList as text)
end tell
'''
        ok, out, err = _osascript(script)
        if not ok:
            return {"ok": False, "layer": "L1_MACOS_NATIVE", "error": err}
        parts = out.split("|||", 1)
        folder = parts[0].strip()
        sel = [ln.strip() for ln in (parts[1] if len(parts) > 1 else "").splitlines() if ln.strip()]
        return {
            "ok": True,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "front_folder": folder,
            "selection": sel,
        }

    if action == "notes_list":
        limit = max(1, min(50, int(params.get("limit", 15))))
        script = f'''
tell application "Notes"
    set outList to {{}}
    set cnt to 0
    repeat with n in notes
        set cnt to cnt + 1
        set end of outList to (name of n)
        if cnt >= {limit} then exit repeat
    end repeat
    set AppleScript's text item delimiters to linefeed
    return outList as text
end tell
'''
        ok, out, err = _osascript(script, timeout=10.0)
        notes = [ln.strip() for ln in out.splitlines() if ln.strip()] if ok else []
        return {
            "ok": ok,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "count": len(notes),
            "notes": notes,
            "error": err if not ok else "",
        }

    if action == "notes_create":
        title = _as_escape(str(params.get("title", "新备忘录")))
        body = _as_escape(str(params.get("body", "")))
        html = f"<h1>{title}</h1><p>{body}</p>"
        script = f'tell application "Notes" to make new note at folder "Notes" with properties {{body:"{html}"}}'
        ok, out, err = _osascript(script)
        return {"ok": ok, "layer": "L1_MACOS_NATIVE", "elapsedMs": round((time.time() - t0) * 1000, 1), "stderr": err}

    if action == "battery":
        proc = subprocess.run(["/usr/bin/pmset", "-g", "batt"], capture_output=True, text=True, timeout=3)
        return {
            "ok": proc.returncode == 0,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "info": proc.stdout.strip(),
        }

    if action == "volume_get":
        ok, out, err = _osascript('set vs to get volume settings\nreturn ((output volume of vs) as text) & "," & ((output muted of vs) as text)')
        parts = out.split(",") if ok and "," in out else ["", ""]
        return {
            "ok": ok,
            "layer": "L1_MACOS_NATIVE",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "volume": int(parts[0]) if parts[0].isdigit() else None,
            "muted": parts[1].strip().lower() == "true" if len(parts) > 1 else None,
            "stderr": err,
        }

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
