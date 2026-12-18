"""L1 Native Adapter: WorkBuddy AI (Zero-Screenshot, Zero-Mouse Bidirectional IPC & Direct Storage).
- Read path (<15 ms, works even when WorkBuddy AI is minimized or closed):
  * Local probe HTTP 18488..18490
  * Direct read-only SQLite ~/.workbuddy-ai/workbuddy.db
  * Direct JSONL transcript reader ~/.workbuddy-ai/projects/*/<session_id>.jsonl
- Bidirectional IPC path (0 screenshots, 0 mouse/keyboard, background silent):
  * Electron CDP port (default 9231, launched via `open -g -a "WorkBuddy AI" --args --remote-debugging-port=9231`)
  * Invokes native preload daemon bridge `window.__wbInvoke(channel, undefined, ...args)`
  * Note: arg[1] MUST be `undefined` (reserved for trusted subject context in main/im-window-host.js)
  * `session:sendMessage` directly awaits the full model turn and returns `_meta["codebuddy.ai"]["lastAssistantText"]`.
"""
import glob
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.request

ADAPTER_META = {
    "id": "workbuddy",
    "match_apps": ["workbuddy ai", "workbuddy", "com.workbuddy.workbuddy-ai"],
    "layer": "L1_CDP_IPC_AND_LOCAL_DB",
    "description": (
        "Zero-screenshot, zero-mouse bidirectional L1 bridge to WorkBuddy AI: "
        "probe local service (18488), read SQLite/JSONL transcripts silently (<15ms), "
        "and send/receive full turns in background via Electron CDP (9231) + window.__wbInvoke."
    ),
    "actions": {
        "status": "Probe WorkBuddy local HTTP endpoint (18488), CDP IPC port (9231), and latest active session.",
        "list_sessions": "List recent WorkBuddy sessions from local SQLite workbuddy.db (<5ms). Params: {limit?: int}",
        "read_session": "Read latest messages directly from JSONL transcript (0 screenshots, works when closed). Params: {session_id?: str, limit?: int, role?: 'assistant'|'user'|'all'}",
        "cdp_status": "Check Electron CDP port (default 9231) and verify window.__wbInvoke readiness. Params: {port?: int}",
        "cdp_list_sessions": "Query live daemon sessions via window.__wbInvoke('session:list'). Params: {port?: int, limit?: int}",
        "cdp_ask": "Send a message in background via window.__wbInvoke('session:sendMessage') and return full assistant reply (0 screenshots, 0 GUI). Params: {prompt: str, session_id?: str, cwd?: str, model?: str, mode?: str, port?: int, timeout_sec?: int}",
    },
}

WB_HOME = os.environ.get("WORKBUDDY_CONFIG_DIR") or os.path.expanduser("~/.workbuddy-ai")
WB_DB = os.path.join(WB_HOME, "workbuddy.db")
WB_PROJECTS = os.path.join(WB_HOME, "projects")
DEFAULT_CDP_PORT = int(os.environ.get("WORKBUDDY_CDP_PORT", "9231"))


def _get_cdp_eval(ctx=None):
    if ctx and callable(ctx.get("cdp_eval")):
        return ctx["cdp_eval"]
    src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    import cdp  # local zero-dependency RFC6455 CDP module
    return cdp.eval_cdp


def _probe_http():
    for port in (18488, 18489, 18490):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/workbuddy/probe", timeout=0.4) as r:
                data = json.loads(r.read().decode("utf-8", "ignore"))
                data["port"] = port
                return data
        except Exception:
            pass
    return {"ok": False}


def _probe_cdp(port: int = DEFAULT_CDP_PORT):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.4) as r:
            ver = json.loads(r.read().decode("utf-8", "ignore"))
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=0.4) as r:
            tabs = json.loads(r.read().decode("utf-8", "ignore"))
        pages = [t for t in tabs if t.get("type") == "page"]
        return {
            "ok": True,
            "port": port,
            "browser": ver.get("Browser", ""),
            "pages": len(pages),
        }
    except Exception as e:
        return {"ok": False, "port": port, "error": str(e)}


def _find_jsonl(session_id: str = None):
    if session_id:
        matches = glob.glob(os.path.join(WB_PROJECTS, "*", f"{session_id}.jsonl"))
        if matches:
            return matches[0]
        return None
    all_files = glob.glob(os.path.join(WB_PROJECTS, "*", "*.jsonl"))
    if not all_files:
        return None
    all_files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return all_files[0]


def _extract_text(obj: dict) -> str:
    content = obj.get("content")
    if isinstance(content, list):
        parts = []
        for c in content:
            if isinstance(c, dict) and c.get("text"):
                parts.append(str(c["text"]))
        return "\n".join(parts).strip()
    if isinstance(content, str):
        return content.strip()
    return ""


def _list_sessions_db(limit: int = 10):
    if not os.path.isfile(WB_DB):
        return []
    conn = sqlite3.connect(f"file:{WB_DB}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()]
        order_col = "updated_at" if "updated_at" in cols else ("updatedAt" if "updatedAt" in cols else cols[0])
        rows = conn.execute(f"SELECT * FROM sessions ORDER BY {order_col} DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            out.append({
                "id": d.get("id") or d.get("session_id"),
                "title": d.get("title") or d.get("name") or "",
                "cwd": d.get("cwd") or d.get("workspace_path") or "",
                "updated": d.get(order_col),
            })
        return out
    finally:
        conn.close()


def _read_session_jsonl(session_id: str = None, role_filter: str = "all", limit: int = 4):
    path = _find_jsonl(session_id)
    if not path:
        return None, []
    msgs = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if obj.get("type") != "message":
                continue
            role = (obj.get("role") or "").lower()
            if role_filter != "all" and role != role_filter:
                continue
            txt = _extract_text(obj)
            if not txt:
                continue
            pd = obj.get("providerData") or {}
            msgs.append({
                "id": obj.get("id"),
                "role": role,
                "status": obj.get("status"),
                "model": pd.get("model"),
                "timestamp": obj.get("timestamp"),
                "length": len(txt),
                "text": txt,
            })
    return path, msgs[-limit:], len(msgs)


def run(action: str, params: dict, ctx: dict = None):
    t0 = time.time()
    params = params or {}
    port = int(params.get("port", DEFAULT_CDP_PORT))

    if action == "status":
        probe = _probe_http()
        cdp_info = _probe_cdp(port)
        latest_jsonl = _find_jsonl()
        sid = os.path.basename(latest_jsonl)[:-6] if latest_jsonl else None
        return {
            "ok": True,
            "layer": "L1_CDP_IPC_AND_LOCAL_DB",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "desktop_probe": probe,
            "cdp_ipc": cdp_info,
            "latest_session_id": sid,
            "latest_transcript": latest_jsonl,
        }

    if action == "list_sessions":
        limit = max(1, min(50, int(params.get("limit", 10))))
        sessions = _list_sessions_db(limit=limit)
        return {
            "ok": True,
            "layer": "L1_LOCAL_DB",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "count": len(sessions),
            "sessions": sessions,
        }

    if action == "read_session":
        sid = params.get("session_id")
        role_filter = (params.get("role") or "all").lower()
        limit = max(1, min(30, int(params.get("limit", 4))))
        res_tuple = _read_session_jsonl(sid, role_filter=role_filter, limit=limit)
        if res_tuple[0] is None:
            return {"ok": False, "error": f"No WorkBuddy JSONL transcript found for session_id={sid!r}"}
        path, sliced, total = res_tuple
        return {
            "ok": True,
            "layer": "L1_LOCAL_JSONL",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "session_id": os.path.basename(path)[:-6],
            "total_messages": total,
            "returned": len(sliced),
            "messages": sliced,
        }

    if action == "cdp_status":
        info = _probe_cdp(port)
        if not info.get("ok"):
            return {
                "ok": False,
                "layer": "L1_CDP_IPC",
                "elapsedMs": round((time.time() - t0) * 1000, 1),
                "cdp": info,
                "hint": f'Launch WorkBuddy in background with CDP: open -g -a "WorkBuddy AI" --args --remote-debugging-port={port}',
            }
        cdp_eval = _get_cdp_eval(ctx)
        ev = cdp_eval({
            "port": port,
            "expression": "({hasWbInvoke: typeof window.__wbInvoke === 'function', version: window.__WORKBUDDY_VERSION__ || null})",
            "await_promise": False,
            "timeout_sec": 5.0,
        })
        return {
            "ok": bool(ev.get("ok") and (ev.get("value") or {}).get("hasWbInvoke")),
            "layer": "L1_CDP_IPC",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "cdp": info,
            "bridge": ev.get("value"),
        }

    if action == "cdp_list_sessions":
        limit = max(1, min(50, int(params.get("limit", 10))))
        cdp_eval = _get_cdp_eval(ctx)
        js = f"""(async () => {{
  if (typeof window.__wbInvoke !== 'function') return {{ ok: false, error: 'window.__wbInvoke unavailable' }};
  const r = await window.__wbInvoke('session:list', undefined, {{ limit: {limit} }});
  const agents = Array.isArray(r) ? r : (r?.agents || []);
  return {{
    ok: true,
    count: agents.length,
    sessions: agents.slice(0, {limit}).map(a => ({{
      id: a.id || a.sessionId,
      name: a.name || '',
      status: a.status || '',
      model: a.model || '',
      mode: a.mode || '',
      cwd: a.cwd || '',
      updatedAt: a.updatedAt || null
    }}))
  }};
}})()"""
        ev = cdp_eval({"port": port, "expression": js, "await_promise": True, "timeout_sec": 10.0})
        if not ev.get("ok"):
            return {"ok": False, "layer": "L1_CDP_IPC", "error": ev.get("error") or ev.get("exception")}
        val = ev.get("value") or {}
        return {
            "ok": bool(val.get("ok")),
            "layer": "L1_CDP_IPC",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            **{k: v for k, v in val.items() if k != "ok"},
        }

    if action == "cdp_ask":
        prompt = str(params.get("prompt") or "").strip()
        if not prompt:
            return {"ok": False, "error": "Missing prompt"}
        sid = params.get("session_id")
        cwd = params.get("cwd")
        model = params.get("model")
        mode = params.get("mode") or "craft"
        timeout_sec = float(params.get("timeout_sec", 120.0))

        # Auto-resolve latest session if session_id not provided
        if not sid:
            latest = _find_jsonl()
            if not latest:
                return {"ok": False, "error": "No session_id provided and no existing session found"}
            sid = os.path.basename(latest)[:-6]

        cdp_eval = _get_cdp_eval(ctx)
        js = f"""(async () => {{
  if (typeof window.__wbInvoke !== 'function') return {{ ok: false, error: 'window.__wbInvoke unavailable' }};
  const sid = {json.dumps(sid)};
  const text = {json.dumps(prompt)};
  const reqCwd = {json.dumps(cwd)};
  const reqModel = {json.dumps(model)};
  const reqMode = {json.dumps(mode)};

  const sess = await window.__wbInvoke('session:get', undefined, sid);
  if (!sess || sess.__wbError) {{
    return {{ ok: false, stage: 'session:get', error: sess || 'Session not found' }};
  }}
  const useCwd = reqCwd || sess.cwd || '';
  const useModel = reqModel || sess.model || 'deepseek-v4.1-flash';
  const useMode = reqMode || sess.mode || 'craft';

  const loaded = await window.__wbInvoke('session:load', undefined, sid, {{ cwd: useCwd }});
  if (loaded && loaded.__wbError) {{
    return {{ ok: false, stage: 'session:load', error: loaded }};
  }}

  const sent = await window.__wbInvoke(
    'session:sendMessage',
    undefined,
    sid,
    [{{ type: 'text', text }}],
    {{
      timestamp: new Date().toISOString(),
      'codebuddy.ai': {{
        mode: useMode,
        model: useModel,
        agentRuntime: 'local-agent'
      }}
    }}
  );
  if (!sent || sent.__wbError) {{
    return {{ ok: false, stage: 'session:sendMessage', error: sent }};
  }}
  const cbMeta = (sent._meta && sent._meta['codebuddy.ai']) || {{}};
  return {{
    ok: true,
    session_id: sid,
    model: useModel,
    mode: useMode,
    stopReason: sent.stopReason || null,
    finishReason: sent._meta ? sent._meta['codebuddy.ai/finishReason'] : null,
    outcome: sent._meta ? sent._meta['codebuddy.ai/outcome'] : null,
    requestId: sent._meta ? sent._meta['codebuddy.ai/requestId'] : null,
    reply: cbMeta.lastAssistantText || ''
  }};
}})()"""
        ev = cdp_eval({"port": port, "expression": js, "await_promise": True, "timeout_sec": timeout_sec})
        if not ev.get("ok"):
            return {
                "ok": False,
                "layer": "L1_CDP_IPC",
                "elapsedMs": round((time.time() - t0) * 1000, 1),
                "error": ev.get("error") or ev.get("exception"),
            }
        val = ev.get("value") or {}
        if not val.get("ok"):
            return {
                "ok": False,
                "layer": "L1_CDP_IPC",
                "elapsedMs": round((time.time() - t0) * 1000, 1),
                **{k: v for k, v in val.items() if k != "ok"},
            }
        # Fallback to JSONL if lastAssistantText was empty for any reason
        reply = val.get("reply") or ""
        if not reply:
            res_tuple = _read_session_jsonl(sid, role_filter="assistant", limit=1)
            if res_tuple[0] is not None and res_tuple[1]:
                reply = res_tuple[1][-1].get("text", "")
        return {
            "ok": True,
            "layer": "L1_CDP_IPC",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "session_id": val.get("session_id"),
            "model": val.get("model"),
            "mode": val.get("mode"),
            "stopReason": val.get("stopReason"),
            "finishReason": val.get("finishReason"),
            "outcome": val.get("outcome"),
            "requestId": val.get("requestId"),
            "reply": reply,
        }

    return {"ok": False, "error": f"Unknown action: {action}", "available": list(ADAPTER_META["actions"].keys())}
