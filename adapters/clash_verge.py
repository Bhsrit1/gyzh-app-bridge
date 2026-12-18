"""L1 Adapter: Clash Verge / mihomo (direct Unix Socket control, <15ms, zero UI interaction)."""
import json
import os
import subprocess
import urllib.parse

ADAPTER_META = {
    "id": "clash_verge",
    "match_apps": ["clash verge", "io.github.clash-verge-rev.clash-verge-rev", "mihomo"],
    "layer": "L1_UNIX_SOCKET",
    "description": "Direct millisecond control of local Clash Verge / verge-mihomo via Unix Socket.",
    "actions": {
        "status": "Get current active proxy group, selected node, and optional chain dialer-proxy.",
        "list_group": "List nodes in a proxy group. Params: {group?: str}",
        "switch": "Switch selected proxy in a group smoothly. Params: {group: str, proxy: str}",
        "version": "Get mihomo core version.",
    },
}


def _default_sock():
    env_sock = os.environ.get("CLASH_VERGE_SOCK")
    if env_sock:
        return env_sock
    uid = os.getuid()
    candidates = [
        f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock",
        "/tmp/verge/verge-mihomo.sock",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return candidates[0]


def _req(method, path, body=None, timeout=5):
    sock = _default_sock()
    cmd = ["curl", "-s", "--max-time", str(timeout), "--unix-socket", sock, "-X", method]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body, ensure_ascii=False)]
    cmd.append(f"http://localhost{path}")
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out) if out.strip() else {"ok": True}


def _pick_primary_group(proxies: dict):
    env_g = os.environ.get("CLASH_PRIMARY_GROUP")
    if env_g and env_g in proxies:
        return env_g
    # Prefer any Selector group that routes into a chain or proxy
    selectors = [
        (name, info) for name, info in proxies.items()
        if isinstance(info, dict) and info.get("type") == "Selector" and name != "GLOBAL"
    ]
    if not selectors:
        return "GLOBAL" if "GLOBAL" in proxies else None
    # Prefer the first non-GLOBAL selector whose current node or sub-group has a dialer-proxy
    for name, info in selectors:
        now = info.get("now")
        target = proxies.get(now, {})
        if target.get("dialer-proxy") or target.get("type") in ("URLTest", "Fallback"):
            return name
    return selectors[0][0]


def run(action: str, params: dict, ctx: dict = None):
    if action == "version":
        return {"ok": True, "layer": "L1_UNIX_SOCKET", "data": _req("GET", "/version")}

    if action == "status":
        proxies = _req("GET", "/proxies").get("proxies", {})
        primary = params.get("group") or _pick_primary_group(proxies)
        selected = proxies.get(primary, {}).get("now") if primary else None
        # Resolve one level of URLTest/Fallback auto-group if present
        sub = proxies.get(selected, {}) if selected else {}
        chain_node = sub.get("now") if sub.get("type") in ("URLTest", "Fallback", "Selector") else selected
        dp = proxies.get(chain_node, {}).get("dialer-proxy") if chain_node else None
        dp_now = proxies.get(dp, {}).get("now") if dp else None
        return {
            "ok": True,
            "layer": "L1_UNIX_SOCKET",
            "primary_group": primary,
            "selected": selected,
            "chain_node": chain_node,
            "relay_group": dp,
            "relay_node": dp_now,
        }

    if action == "list_group":
        proxies = _req("GET", "/proxies").get("proxies", {})
        group = params.get("group") or _pick_primary_group(proxies)
        info = proxies.get(group) if group else None
        if not info:
            return {"ok": False, "error": f"Group not found: {group}"}
        return {
            "ok": True,
            "layer": "L1_UNIX_SOCKET",
            "group": group,
            "now": info.get("now"),
            "all": info.get("all", []),
        }

    if action == "switch":
        group = params.get("group")
        proxy = params.get("proxy")
        if not group or not proxy:
            return {"ok": False, "error": "Missing required params: group, proxy"}
        enc = urllib.parse.quote(group, safe="")
        _req("PUT", f"/proxies/{enc}", {"name": proxy})
        return {"ok": True, "layer": "L1_UNIX_SOCKET", "switched": {group: proxy}}

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
