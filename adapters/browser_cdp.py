"""L1 Adapter: Unified Browser Control (Chrome / Edge AppleScript + Multi-Port CDP Fleet).
Controls both regular Chrome/Edge (via AppleScript, zero mouse hijack) and CDP debug instances
(9222/9223/9224 Gemini fleet, 9229, etc.) via zero-dependency WebSocket JS evaluation.
"""
import json
import subprocess
import time
import urllib.parse
import urllib.request

ADAPTER_META = {
    "id": "browser_cdp",
    "match_apps": ["google chrome", "chrome", "microsoft edge", "edge", "com.google.chrome", "com.microsoft.edgemac"],
    "layer": "L1_BROWSER_HYBRID",
    "description": "Unified millisecond browser control: list/switch/open tabs in Chrome or Edge via AppleScript, plus inspect/extract page text & run JS across all local CDP debug ports.",
    "actions": {
        "tabs": "List all open tabs in Chrome or Edge. Params: {browser?: 'Google Chrome'|'Microsoft Edge', filter?: str}",
        "active_tab": "Get active tab title & URL of Chrome or Edge. Params: {browser?: str}",
        "open_url": "Open URL in a new tab of Chrome or Edge. Params: {url: str, browser?: str}",
        "activate_tab": "Switch to first tab matching keyword in title or URL. Params: {match: str, browser?: str}",
        "cdp_tabs": "Scan local CDP ports (default 9222-9231) and list all debuggable pages. Params: {ports?: [int]}",
        "cdp_read_text": "Extract innerText of a CDP tab silently. Params: {port: int, url_filter?: str, title_filter?: str, max_chars?: int}",
        "cdp_eval": "Run arbitrary JS in a CDP tab. Params: {port: int, expression: str, url_filter?: str, title_filter?: str}",
        "cdp_open_url": "Open a new page tab on a CDP port via /json/new. Params: {port: int, url: str}",
    },
}


def _norm_browser(name: str) -> str:
    n = (name or "Google Chrome").lower()
    if "edge" in n:
        return "Microsoft Edge"
    return "Google Chrome"


def _osascript(script: str, timeout: float = 8.0):
    proc = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=timeout)
    return proc.returncode == 0, proc.stdout.strip(), proc.stderr.strip()


def _scan_cdp(ports=None):
    ports = ports or list(range(9222, 9232))
    out = []
    for p in ports:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/version", timeout=0.25) as r:
                ver = json.loads(r.read().decode("utf-8", "ignore"))
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/list", timeout=0.25) as r:
                tabs = json.loads(r.read().decode("utf-8", "ignore"))
            out.append({
                "port": p,
                "browser": ver.get("Browser", ""),
                "pages": [
                    {"title": t.get("title", ""), "url": t.get("url", ""), "type": t.get("type", "")}
                    for t in tabs if t.get("type") == "page"
                ][:20],
            })
        except Exception:
            pass
    return out


def run(action: str, params: dict, ctx: dict = None):
    t0 = time.time()
    browser = _norm_browser(params.get("browser", "Google Chrome"))

    if action == "active_tab":
        script = f'''
tell application "{browser}"
    if (count of windows) = 0 then return "NO_WINDOW"
    set t to active tab of front window
    return (title of t) & "|||" & (URL of t)
end tell
'''
        ok, out, err = _osascript(script)
        if not ok or out == "NO_WINDOW":
            return {"ok": False, "layer": "L1_BROWSER_APPLESCRIPT", "browser": browser, "error": err or "No open window"}
        title, url = (out.split("|||", 1) + [""])[:2]
        return {
            "ok": True,
            "layer": "L1_BROWSER_APPLESCRIPT",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "browser": browser,
            "title": title,
            "url": url,
        }

    if action == "tabs":
        script = f'''
tell application "{browser}"
    set rows to {{}}
    set wIdx to 0
    repeat with w in windows
        set wIdx to wIdx + 1
        set actIdx to active tab index of w
        set tIdx to 0
        repeat with t in tabs of w
            set tIdx to tIdx + 1
            set isAct to "0"
            if tIdx = actIdx then set isAct to "1"
            set end of rows to (wIdx as text) & "\t" & (tIdx as text) & "\t" & isAct & "\t" & (title of t) & "\t" & (URL of t)
        end repeat
    end repeat
    set AppleScript's text item delimiters to linefeed
    return rows as text
end tell
'''
        ok, out, err = _osascript(script)
        if not ok:
            return {"ok": False, "layer": "L1_BROWSER_APPLESCRIPT", "browser": browser, "error": err}
        flt = (params.get("filter") or "").lower()
        tabs = []
        for ln in out.splitlines():
            parts = ln.split("\t", 4)
            if len(parts) < 5:
                continue
            item = {
                "window": int(parts[0]),
                "index": int(parts[1]),
                "active": parts[2] == "1",
                "title": parts[3],
                "url": parts[4],
            }
            if flt and flt not in item["title"].lower() and flt not in item["url"].lower():
                continue
            tabs.append(item)
        return {
            "ok": True,
            "layer": "L1_BROWSER_APPLESCRIPT",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "browser": browser,
            "count": len(tabs),
            "tabs": tabs,
        }

    if action == "open_url":
        url = str(params.get("url", "")).replace('"', '\\"')
        if not url:
            return {"ok": False, "error": "Missing url"}
        script = f'''
tell application "{browser}"
    if (count of windows) = 0 then make new window
    tell front window to make new tab with properties {{URL:"{url}"}}
end tell
'''
        ok, _, err = _osascript(script)
        return {"ok": ok, "layer": "L1_BROWSER_APPLESCRIPT", "browser": browser, "url": url, "stderr": err}

    if action == "activate_tab":
        match = str(params.get("match", "")).lower()
        if not match:
            return {"ok": False, "error": "Missing match"}
        listed = run("tabs", {"browser": browser}, ctx)
        if not listed.get("ok"):
            return listed
        hit = next((t for t in listed["tabs"] if match in t["title"].lower() or match in t["url"].lower()), None)
        if not hit:
            return {"ok": False, "error": f"No tab matching '{match}' in {browser}"}
        script = f'tell application "{browser}" to set active tab index of window {hit["window"]} to {hit["index"]}'
        ok, _, err = _osascript(script)
        return {"ok": ok, "layer": "L1_BROWSER_APPLESCRIPT", "browser": browser, "activated": hit, "stderr": err}

    if action == "cdp_tabs":
        ports = params.get("ports")
        eps = _scan_cdp([int(p) for p in ports] if isinstance(ports, list) and ports else None)
        return {"ok": True, "layer": "L1_CDP", "elapsedMs": round((time.time() - t0) * 1000, 1), "count": len(eps), "endpoints": eps}

    if action == "cdp_eval":
        cdp_fn = (ctx or {}).get("cdp_eval")
        if not callable(cdp_fn):
            return {"ok": False, "error": "cdp_eval requires MCP ctx (call via gyzh-app-bridge MCP)"}
        return cdp_fn(params)

    if action == "cdp_read_text":
        cdp_fn = (ctx or {}).get("cdp_eval")
        if not callable(cdp_fn):
            return {"ok": False, "error": "cdp_read_text requires MCP ctx (call via gyzh-app-bridge MCP)"}
        max_chars = int(params.get("max_chars", 6000))
        expr = f"JSON.stringify({{title: document.title, url: location.href, text: (document.body ? document.body.innerText : '').slice(0, {max_chars})}})"
        res = cdp_fn({**params, "expression": expr})
        if res.get("ok") and isinstance(res.get("value"), str):
            try:
                res["page"] = json.loads(res["value"])
                del res["value"]
            except Exception:
                pass
        return res

    if action == "cdp_open_url":
        port = int(params.get("port", 9222))
        url = str(params.get("url", "about:blank"))
        req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?{urllib.parse.quote(url, safe=':/?&=')}", method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=3.0) as r:
                data = json.loads(r.read().decode("utf-8", "ignore"))
            return {"ok": True, "layer": "L1_CDP", "port": port, "tab": {"id": data.get("id"), "url": data.get("url")}}
        except Exception as e:
            return {"ok": False, "layer": "L1_CDP", "error": str(e)}

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
