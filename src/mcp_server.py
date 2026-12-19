#!/usr/bin/env python3
"""
gyzh-app-bridge v3.3.0: Hardened, Modular, Concurrent macOS Automation MCP Server.
Zero external Python dependencies.

Upgrades in v3.2.0:
  - Worker: Dedicated stdout/stderr reader threads + Queue (no select+TextIOWrapper bug) + stderr ring + p50/p95 stats
  - Concurrency: Global InputLease serializes write sequences while read calls execute in parallel
  - Security: Defense-in-depth policy (Python + Swift bundleId sync), untargeted write rejection,
    AppleScript body scanner, per-step/per-app rate limiter, failure circuit breaker, JSONL audit log (`app_audit_tail`)
  - Declarative Recipes: Restricted DSL with SHA-256 tamper detection + confirm=True save gate
  - Deep L2 AX: Monotonic epoch refs (@g1e1) + STALE_REF detection + AXIdentifier + Locators + allow_ambiguous=False default + ax_menu
  - Protocol: MCP version negotiation (2024-11-05 / 2025-03-26 / 2025-06-18), ping, cancelled, isError, -32700, instructions
"""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import inspect
import json
import os
import subprocess
import sys
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import audit
import cdp
import compact
import lease as lease_mod
import policy
import re_engine
import recipe as recipe_mod
import router as router_mod
from worker import CORE_BIN, LOGS_DIR, CoreWorker, logger

ADAPTERS_DIR = os.path.join(ROOT_DIR, "adapters")
RECIPES_DIR = os.path.join(ROOT_DIR, "recipes")
POLICY_FILE = os.path.join(ROOT_DIR, "policy.json")
AUDIT_FILE = os.path.join(LOGS_DIR, "audit.jsonl")
ROUTER_STATS_FILE = os.path.join(LOGS_DIR, "channel_stats.json")

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INSTRUCTIONS = (
    "Recommended low-latency workflow: app_probe -> app_inspect (compact @gNeM refs) -> "
    "ax_find / click_ref / ax_set_value (L2 semantic, zero mouse hijack). "
    "Use L1 adapters or declarative recipes (app_run_recipe) whenever available; fall back to L3 OCR/template match only when AX is sparse."
)

POLICY = policy.PolicyEngine(POLICY_FILE)
WORKER = CoreWorker(CORE_BIN, policy_provider=POLICY.export_for_worker)
LEASE = lease_mod.InputLeaseManager(default_wait_sec=10.0, lock_path=os.path.join(LOGS_DIR, "input.lease.lock"))
AUDIT = audit.AuditLog(AUDIT_FILE)
ROUTER = router_mod.InterfaceRouter(ROUTER_STATS_FILE)
SNAPSHOTS = compact.SnapshotStore()
STDOUT_LOCK = threading.Lock()
CANCELLED_IDS = set()
CANCEL_LOCK = threading.Lock()
_POLICY_SYNC_LOCK = threading.Lock()
_LAST_POLICY_MTIME = POLICY.get_mtime()


def _maybe_sync_policy():
    global _LAST_POLICY_MTIME
    cur = POLICY.get_mtime()
    if cur != _LAST_POLICY_MTIME:
        with _POLICY_SYNC_LOCK:
            if cur != _LAST_POLICY_MTIME:
                _LAST_POLICY_MTIME = cur
                try:
                    WORKER.sync_policy(POLICY.export_for_worker())
                except Exception as e:
                    logger.warning("Failed to re-sync policy to worker: %s", e)

# mtime-cached adapter registry (no repeated exec_module on every call)
_ADAPTER_CACHE = {}  # fname -> {"mtime": float, "entry": dict}
_ADAPTER_LOCK = threading.Lock()


def load_adapters(force_reload: bool = False):
    registry = {}
    if not os.path.isdir(ADAPTERS_DIR):
        return registry
    with _ADAPTER_LOCK:
        for fname in sorted(os.listdir(ADAPTERS_DIR)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            path = os.path.join(ADAPTERS_DIR, fname)
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            cached = _ADAPTER_CACHE.get(fname)
            if cached and not force_reload and cached["mtime"] == mtime:
                entry = cached["entry"]
            else:
                mod_name = f"gyzh_adapter_{fname[:-3]}"
                try:
                    spec = importlib.util.spec_from_file_location(mod_name, path)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    meta = getattr(mod, "ADAPTER_META", None)
                    run_fn = getattr(mod, "run", None)
                    if isinstance(meta, dict) and callable(run_fn):
                        entry = {"meta": meta, "run": run_fn, "file": path}
                    else:
                        entry = {"error": "Missing ADAPTER_META or run()", "file": path}
                except Exception as e:
                    entry = {"error": str(e), "file": path}
                _ADAPTER_CACHE[fname] = {"mtime": mtime, "entry": entry}
            key = entry["meta"]["id"] if "meta" in entry else fname[:-3]
            registry[key] = entry
    return registry


def match_adapter(app_query: str, bundle_id: str = ""):
    q = (app_query or "").lower()
    b = (bundle_id or "").lower()
    for aid, entry in load_adapters().items():
        meta = entry.get("meta")
        if not meta:
            continue
        if aid.lower() == q:
            return aid, entry
        for kw in meta.get("match_apps", []):
            kwl = kw.lower()
            if kwl and (kwl in q or q in kwl or (b and kwl in b)):
                return aid, entry
    return None, None


# =============================================================================
# Non-Blocking Wait Helper (Fixed disappear false-positive + cancellable)
# =============================================================================
def _wait_for_nonblocking(args: dict, req_id=None) -> dict:
    match = str(args.get("match", ""))
    if not match:
        return {"ok": False, "error": "Missing match"}
    app = args.get("app")
    mode = str(args.get("mode", "auto")).lower()
    condition = str(args.get("condition", "appear")).lower()
    timeout_ms = int(args.get("timeout_ms", 5000))
    interval_ms = max(80, int(args.get("interval_ms", 200)))
    deadline = time.time() + timeout_ms / 1000.0
    t0 = time.time()
    polls = 0

    while True:
        with CANCEL_LOCK:
            if req_id is not None and req_id in CANCELLED_IDS:
                return {"ok": False, "code": "CANCELLED", "error": "wait_for cancelled by client"}

        polls += 1
        # Prevent disappear false-positive if target app crashed or has no windows
        if condition == "disappear" and app:
            pr = WORKER.call("probe", {"app": app}, timeout=5.0)
            if not pr.get("ok") or not pr.get("windows"):
                return {
                    "ok": False,
                    "code": "TARGET_UNAVAILABLE",
                    "error": f"Cannot verify disappear: target app '{app}' is not running or has no visible windows",
                }

        found = None
        found_layer = ""

        if mode in ("auto", "ax") and app:
            ax = WORKER.call("ax-find", {
                "app": app, "match": match,
                "role": args.get("role"),
                "identifier": args.get("identifier"),
                "pathHint": args.get("path_hint"),
                "topK": 1,
            }, timeout=8.0)
            if ax.get("ok") and ax.get("candidates"):
                c0 = ax["candidates"][0]
                if args.get("require_enabled") and not c0.get("enabled", True):
                    found = None
                else:
                    found = c0
                    found_layer = "L2_AX"

        if found is None and mode in ("auto", "ocr"):
            ocr = WORKER.call("ocr", {
                "app": app,
                "windowTitle": args.get("window_title"),
                "filter": match,
                "level": args.get("level", "accurate"),
            }, timeout=25.0)
            if ocr.get("ok") and ocr.get("items"):
                found = ocr["items"][0]
                found_layer = "L3_NPU_OCR"

        elapsed_ms = round((time.time() - t0) * 1000, 1)
        if condition == "appear" and found is not None:
            return {"ok": True, "condition": "appear", "layer": found_layer, "polls": polls, "elapsedMs": elapsed_ms, "matched": found}
        if condition == "disappear" and found is None:
            return {"ok": True, "condition": "disappear", "polls": polls, "elapsedMs": elapsed_ms}
        if time.time() >= deadline:
            return {"ok": False, "code": "TIMEOUT", "error": f"Timeout waiting for '{match}' to {condition}", "polls": polls, "elapsedMs": elapsed_ms}
        time.sleep(interval_ms / 1000.0)


# =============================================================================
# Structured Expectation Evaluator
# =============================================================================
def _get_json_path(obj, path: str):
    cur = obj
    for part in str(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None, False
    return cur, True


def check_expectation(expect: dict, step_result: dict) -> tuple:
    if not isinstance(expect, dict) or not expect:
        return True, None
    # Structured form: {path, op, value}
    if "path" in expect:
        op = str(expect.get("op", "eq")).lower()
        actual, exists = _get_json_path(step_result, expect["path"])
        target = expect.get("value")
        if op == "exists":
            return (exists, None if exists else f"Expectation failed: path '{expect['path']}' does not exist")
        if not exists:
            return False, f"Expectation failed: path '{expect['path']}' missing in result"
        if op == "eq":
            ok = actual == target
        elif op == "neq":
            ok = actual != target
        elif op == "contains":
            ok = str(target) in str(actual)
        elif op == "not_contains":
            ok = str(target) not in str(actual)
        elif op == "gt":
            ok = float(actual) > float(target)
        elif op == "lt":
            ok = float(actual) < float(target)
        else:
            return False, f"Unknown expect op '{op}'"
        return (True, None) if ok else (False, f"Expectation failed: {expect['path']} ({actual!r}) {op} {target!r}")

    # Shorthand form: {contains / not_contains}
    blob = json.dumps(step_result, ensure_ascii=False)
    if "contains" in expect and str(expect["contains"]) not in blob:
        return False, f"Expectation failed: result did not contain '{expect['contains']}'"
    if "not_contains" in expect and str(expect["not_contains"]) in blob:
        return False, f"Expectation failed: result unexpectedly contained '{expect['not_contains']}'"
    return True, None


# =============================================================================
# Tool Implementations
# =============================================================================
def tool_app_status(_args, _req_id=None):
    perms = WORKER.call("permissions")
    ping = WORKER.call("ping")
    front = WORKER.call("frontmost")
    apps = WORKER.call("list-apps")
    pol = POLICY.load()
    adapters = {
        aid: {
            "layer": e["meta"]["layer"],
            "description": e["meta"]["description"],
            "actions": list(e["meta"]["actions"].keys()),
        }
        for aid, e in load_adapters().items()
        if "meta" in e
    }
    recipes = [
        {"id": r["id"], "app": r.get("app", ""), "steps": r.get("steps_count", 0), "sha256_valid": r.get("sha256_valid")}
        for r in recipe_mod.list_recipes(RECIPES_DIR)
        if "error" not in r
    ]
    return {
        "ok": True,
        "version": "3.3.0",
        "frontmost": front if front.get("ok") else None,
        "worker": ping,
        "diagnostics": WORKER.diagnostics(),
        "input_lease": LEASE.status(),
        "permissions": perms,
        "policy": {
            "mode": pol["mode"],
            "policy_error": pol.get("_policy_error"),
            "allow_untargeted_write": pol["allow_untargeted_write"],
            "allow_applescript": pol["allow_applescript"],
            "allow_cdp_eval": pol["allow_cdp_eval"],
            "allow_code_compile": pol["allow_code_compile"],
            "allow_trusted_recipe_steps": pol["allow_trusted_recipe_steps"],
            "recipe_allowlist_count": len(pol.get("recipe_sha256_allowlist") or []),
            "adapter_allowlist_enforced": bool(pol.get("enforce_adapter_allowlist", False)),
            "adapter_allowlist_count": len(pol.get("adapter_sha256_allowlist") or {}),
            "max_write_steps_per_minute": pol["max_write_steps_per_minute"],
            "blocked_apps_count": len(pol.get("blocked_apps") or []),
            "blocked_bundle_ids_count": len(pol.get("blocked_bundle_ids") or []),
        },
        "l1_adapters": adapters,
        "declarative_recipes": recipes,
        "running_apps": apps.get("apps", []) if apps.get("ok") else [],
    }


def tool_app_probe(args, _req_id=None):
    app = args.get("app", "")
    if not app:
        return {"ok": False, "error": "Missing required parameter: app"}
    core_probe = WORKER.call("probe", {"app": app})
    if core_probe.get("policy_denied"):
        return core_probe
    bundle_id = core_probe.get("bundleId", "") if core_probe.get("ok") else ""
    aid, aentry = match_adapter(app, bundle_id)

    channels = []

    if aid:
        channels.append({
            "layer": "L1_ADAPTER",
            "adapter_id": aid,
            "actions": list(aentry["meta"]["actions"].keys()),
            "background": True,
        })

    auto_re = None
    if core_probe.get("ok"):
        if core_probe.get("isElectronOrCEF"):
            t_cdp = time.time()
            eps = cdp.scan_cdp_ports()
            cdp_ms = round((time.time() - t_cdp) * 1000.0, 1)
            app_low = (core_probe.get("name") or app).lower()
            matched_ep = None
            for ep in eps:
                for tab in ep.get("tabs", []):
                    title_l = (tab.get("title") or "").lower()
                    url_l = (tab.get("url") or "").lower()
                    if any(tok and (tok in title_l or tok in url_l) for tok in app_low.split()):
                        matched_ep = ep
                        break
                if matched_ep:
                    break
            if matched_ep:
                channels.append({
                    "layer": "L1_CDP_IPC",
                    "port": matched_ep["port"],
                    "measured_ms": cdp_ms,
                    "background": True,
                    "note": f"Live CDP debugging port {matched_ep['port']} detected; lowest-latency JS/IPC path",
                })
            else:
                channels.append({
                    "layer": "L1_CDP_CANDIDATE",
                    "background": True,
                    "note": "Electron/CEF app: expose live CDP via --remote-debugging-port=<port> for ~10ms silent IPC",
                })
        if core_probe.get("hasAppleScriptDictionary"):
            channels.append({
                "layer": "L1_APPLESCRIPT",
                "background": True,
                "note": "Exposes .sdef AppleScript dictionary (requires allow_applescript=true)",
            })
        if core_probe.get("axSampleCount", 0) >= 3:
            channels.append({
                "layer": "L2_AX_SEMANTIC",
                "sample_nodes": core_probe.get("axSampleCount", 0),
                "measured_ms": core_probe.get("workerMs"),
                "background": True,
            })
        if core_probe.get("windows"):
            channels.append({
                "layer": "L3_NPU_OCR_AND_TEMPLATE",
                "window_count": len(core_probe.get("windows", [])),
                "background": False,
            })

        # Passive recon to discover local HTTP/Socket/SQLite interfaces for onboarding selection
        auto_re = re_engine.analyze_app(core_probe, deep=False)
        if auto_re.get("listening_ports") or auto_re.get("unix_sockets"):
            channels.append({
                "layer": "L1_LOCAL_SOCKET_OR_HTTP",
                "ports": auto_re.get("listening_ports", [])[:5],
                "sockets": auto_re.get("unix_sockets", [])[:5],
                "background": True,
                "note": "Local listening TCP/Unix socket detected; prime candidate for <10ms L1 adapter",
            })
        if auto_re.get("sqlite_dbs"):
            channels.append({
                "layer": "L1_LOCAL_DB_OR_JSONL",
                "dbs": auto_re.get("sqlite_dbs", [])[:5],
                "background": True,
                "note": "Local SQLite DB detected; prime candidate for <15ms read-only L1 adapter",
            })

    ranked = ROUTER.rank_channels(core_probe.get("name") or app, channels) if channels else []
    recommended = ranked[0]["layer"] if ranked else "L4_NEED_RE"
    has_direct_l1 = any(c["layer"] in ("L1_ADAPTER", "L1_CDP_IPC", "L1_APPLESCRIPT", "L1_LOCAL_SOCKET_OR_HTTP", "L1_LOCAL_DB_OR_JSONL") for c in ranked)

    return {
        "ok": True,
        "app": core_probe.get("name") or app,
        "recommended_layer": recommended,
        "selection_rule": "lowest effective_cost_ms = measured_or_ewma_ms + foreground_penalty + failure_penalty",
        "has_direct_l1": has_direct_l1,
        "available_channels": ranked,
        "historical_stats": ROUTER.get_app_stats(core_probe.get("name") or app),
        "auto_re_recon": auto_re,
        "probe_detail": core_probe,
    }


def tool_app_inspect(args, _req_id=None):
    app = args.get("app")
    mode = args.get("mode", "auto")
    text_filter = args.get("filter")
    window_title = args.get("window_title")
    use_compact = bool(args.get("compact", True))
    use_diff = bool(args.get("diff", False))
    offset = int(args.get("offset", 0))
    limit = int(args.get("limit", 60))
    session_id = str(args.get("session_id") or "default")

    if mode == "capture":
        save_path = args.get("save_path") or os.path.join(LOGS_DIR, f"cap_{int(time.time()*1000)}.png")
        res = WORKER.call("capture", {"app": app, "windowTitle": window_title, "savePath": save_path})
        return {"ok": res.get("ok", False), "layer": "L3_GPU_CAPTURE", "data": res}

    if mode in ("auto", "ax") and app:
        res = WORKER.call("ax-tree", {
            "app": app,
            "depth": int(args.get("depth", 6)),
            "max": int(args.get("max", 180)),
            "maxValLen": int(args.get("max_val_len", 160)),
            "interactiveOnly": bool(args.get("interactive_only", False)),
            "aggregate": bool(args.get("aggregate", True)),
            "filter": text_filter,
            "role": args.get("role"),
            "assignRefs": True,
        })
        if res.get("policy_denied"):
            return res
        if res.get("ok") and (res.get("count", 0) > 0 or mode == "ax"):
            return compact.pack_inspect_response(
                "L2_AX_TREE", res, app=app, compact=use_compact, diff=use_diff,
                offset=offset, limit=limit, store=SNAPSHOTS, session_id=session_id,
            )

    res = WORKER.call("ocr", {
        "app": app,
        "windowTitle": window_title,
        "lang": args.get("lang", "zh-Hans,en-US"),
        "level": args.get("level", "accurate"),
        "filter": text_filter,
        "savePath": args.get("save_path"),
    }, timeout=30.0)
    if res.get("policy_denied"):
        return res
    return compact.pack_inspect_response(
        "L3_NPU_OCR", res, app=app or "screen", compact=use_compact, diff=use_diff,
        offset=offset, limit=limit, store=SNAPSHOTS, session_id=session_id,
    )


def _exec_find_image_core(args):
    tpl = args.get("template_path", "")
    if not tpl:
        return {"ok": False, "error": "Missing template_path"}
    res = WORKER.call("find-image", {
        "app": args.get("app"),
        "windowTitle": args.get("window_title"),
        "templatePath": tpl,
        "threshold": float(args.get("threshold", 0.85)),
    })
    if res.get("ok") and args.get("click"):
        if args.get("app"):
            WORKER.call("focus", {"app": args["app"]})
            time.sleep(0.06)
        clk = WORKER.call("click", {
            "app": args.get("app"),
            "x": res["cx"],
            "y": res["cy"],
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "restoreCursor": bool(args.get("restore_cursor", True)),
        })
        res["click"] = clk
        res["foregroundRequired"] = True
    return {"ok": res.get("ok", False), "layer": "L3_ACCELERATE_TEMPLATE", "data": res}


def tool_app_find_image(args, _req_id=None):
    if args.get("click"):
        try:
            with LEASE.hold(owner=f"find_image:{args.get('app','global')}") as ls:
                r = _exec_find_image_core(args)
                r["queueMs"] = ls["queue_ms"]
                return r
        except lease_mod.InputLeaseError as e:
            return {"ok": False, "code": "BUSY", "error": str(e)}
    return _exec_find_image_core(args)


def _exec_act_unlocked(args, req_id=None):
    action = args.get("action", "click_text")
    app = args.get("app")

    if action == "focus":
        return WORKER.call("focus", {"app": app})

    if action == "ax_find":
        res = WORKER.call("ax-find", {
            "app": app,
            "match": str(args.get("match", "")),
            "identifier": args.get("identifier"),
            "role": args.get("role"),
            "pathHint": args.get("path_hint"),
            "topK": int(args.get("top_k", 5)),
            "depth": int(args.get("depth", 8)),
        })
        if res.get("ok") and args.get("compact", True):
            lines = [
                f"{c['ref']} (score={int(c['score'])}) {compact.format_ax_line(c)} path={c['path']}"
                for c in res.get("candidates", [])
            ]
            return {
                "ok": True,
                "layer": "L2_AX_SEMANTIC",
                "ambiguous": res.get("ambiguous", False),
                "totalMatched": res.get("totalMatched", 0),
                "candidates_view": "\n".join(lines),
                "refs": [c["ref"] for c in res.get("candidates", [])],
                "locators": [c.get("locator") for c in res.get("candidates", [])],
            }
        return res

    if action == "click_ref":
        ref = str(args.get("ref", ""))
        if not ref:
            return {"ok": False, "error": "Missing ref (e.g. '@g1e1')"}
        return WORKER.call("ax-act-ref", {
            "ref": ref,
            "op": "press",
            "verify": bool(args.get("verify", True)),
            "requireChange": bool(args.get("require_change", False)),
            "restoreCursor": bool(args.get("restore_cursor", True)),
        })

    if action == "ax_menu":
        return WORKER.call("ax-menu", {"app": app, "menuPath": args.get("menu_path") or []})

    if action == "click_xy":
        if app and args.get("focus", False):
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("click", {
            "app": app,
            "x": float(args["x"]),
            "y": float(args["y"]),
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "modifiers": args.get("modifiers") or [],
            "restoreCursor": bool(args.get("restore_cursor", True)),
        })

    if action == "drag":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("drag", {
            "app": app,
            "x1": float(args["x1"]), "y1": float(args["y1"]),
            "x2": float(args["x2"]), "y2": float(args["y2"]),
            "steps": int(args.get("steps", 16)),
            "durationMs": int(args.get("duration_ms", 240)),
        })

    if action == "scroll":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.04)
        p = {"app": app, "dy": int(args.get("dy", -300)), "dx": int(args.get("dx", 0)), "unit": args.get("unit", "pixel")}
        if "x" in args and "y" in args:
            p["x"] = float(args["x"]); p["y"] = float(args["y"])
        return WORKER.call("scroll", p)

    if action == "ax_set_value":
        if args.get("ref"):
            return WORKER.call("ax-act-ref", {
                "ref": str(args["ref"]),
                "op": "set_value",
                "text": str(args.get("text", "")),
                "verify": bool(args.get("verify", True)),
                "requireChange": bool(args.get("require_change", False)),
            })
        return WORKER.call("ax-set-value", {
            "app": app,
            "match": args.get("match", ""),
            "identifier": args.get("identifier"),
            "role": args.get("role", "AXTextField"),
            "pathHint": args.get("path_hint"),
            "text": str(args.get("text", "")),
            "enter": bool(args.get("enter", False)),
            "verify": bool(args.get("verify", True)),
        })

    if action == "type":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.06)
        return WORKER.call("type", {
            "app": app,
            "text": str(args.get("text", "")),
            "enter": bool(args.get("enter", False)),
            "forcePaste": bool(args.get("force_paste", False)),
        })

    if action == "hotkey":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("hotkey", {"app": app, "keys": str(args.get("keys", ""))})

    if action == "wait_for":
        return _wait_for_nonblocking(args, req_id=req_id)

    if action == "click_image":
        return _exec_find_image_core({**args, "click": True})

    if action == "click_text":
        match = str(args.get("match", ""))
        if not match and not args.get("identifier"):
            return {"ok": False, "error": "Missing match or identifier"}
        prefer = args.get("mode", "auto")
        if prefer in ("auto", "ax") and app:
            ax_res = WORKER.call("ax-press", {
                "app": app,
                "match": match,
                "identifier": args.get("identifier"),
                "role": args.get("role"),
                "pathHint": args.get("path_hint"),
                "allowAmbiguous": bool(args.get("allow_ambiguous", False)),
                "verify": bool(args.get("verify", True)),
                "requireChange": bool(args.get("require_change", False)),
                "restoreCursor": bool(args.get("restore_cursor", True)),
            })
            if ax_res.get("ok"):
                return {"ok": True, "layer": "L2_AX_SEMANTIC", "result": ax_res}
            if ax_res.get("ambiguous") or ax_res.get("policy_denied"):
                return {"ok": False, "layer": "L2_AX_SEMANTIC", **ax_res}
        ocr_res = WORKER.call("ocr", {
            "app": app,
            "windowTitle": args.get("window_title"),
            "filter": match,
            "level": args.get("level", "accurate"),
        }, timeout=30.0)
        if not ocr_res.get("ok"):
            return {"ok": False, "layer": "L3_NPU_OCR", "error": ocr_res.get("error", "OCR failed")}
        items = ocr_res.get("items", [])
        if not items:
            return {"ok": False, "layer": "L3_NPU_OCR", "error": f"Text '{match}' not found via AX or Vision OCR"}
        hit = items[0]
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.06)
        clk = WORKER.call("click", {
            "app": app,
            "x": hit["cx"], "y": hit["cy"],
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "restoreCursor": bool(args.get("restore_cursor", True)),
        })
        return {"ok": clk.get("ok", False), "layer": "L3_NPU_OCR_CLICK", "foregroundRequired": True, "matched": hit, "click": clk}

    return {"ok": False, "error": f"Unknown action: {action}"}


def tool_app_act(args, req_id=None):
    action = args.get("action", "click_text")
    if action in ("ax_find", "wait_for"):
        return _exec_act_unlocked(args, req_id=req_id)
    try:
        with LEASE.hold(owner=f"act:{action}:{args.get('app') or args.get('ref') or 'x'}") as ls:
            res = _exec_act_unlocked(args, req_id=req_id)
            res["queueMs"] = ls["queue_ms"]
            if args.get("app") and not res.get("policy_denied") and not res.get("ambiguous"):
                POLICY.record_outcome(args["app"], bool(res.get("ok")))
            return res
    except lease_mod.InputLeaseError as e:
        return {"ok": False, "code": "BUSY", "error": str(e)}


def tool_app_adapter_call(args, _req_id=None):
    adapter_id = args.get("adapter", "")
    action = args.get("action", "")
    params = args.get("params") or {}
    adapters = load_adapters(force_reload=bool(args.get("reload", False)))
    entry = adapters.get(adapter_id)
    if not entry or "run" not in entry:
        return {"ok": False, "error": f"Adapter not found: {adapter_id}", "available": list(adapters.keys())}
    ok_int, err_int = POLICY.check_adapter_integrity(adapter_id, entry.get("file", ""))
    if not ok_int:
        return {"ok": False, "policy_denied": True, "error": err_int}
    try:
        fn = entry["run"]
        sig = inspect.signature(fn)
        if len(sig.parameters) >= 3:
            ctx = {
                "core": WORKER.call,
                "cdp_eval": cdp.eval_cdp,
                "applescript": tool_app_applescript,
            }
            return fn(action, params, ctx)
        return fn(action, params)
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tool_app_cdp_probe(args, _req_id=None):
    ports = args.get("ports")
    ports = [int(p) for p in ports] if isinstance(ports, list) and ports else None
    found = cdp.scan_cdp_ports(ports)
    return {"ok": True, "count": len(found), "endpoints": found}


def tool_app_cdp_eval(args, _req_id=None):
    pol = POLICY.load()
    if pol.get("_policy_error") or not pol.get("allow_cdp_eval", False):
        return {"ok": False, "policy_denied": True, "error": "CDP JS evaluation is disabled by policy"}
    return cdp.eval_cdp(args)


def tool_app_applescript(args, _req_id=None):
    pol = POLICY.load()
    if pol.get("_policy_error") or not pol.get("allow_applescript", False):
        return {"ok": False, "policy_denied": True, "error": "AppleScript/JXA execution is disabled by policy"}
    script = args.get("script", "")
    if not script:
        return {"ok": False, "error": "Missing script"}
    lang = (args.get("language") or "applescript").lower()
    timeout = float(args.get("timeout_sec", 10.0))
    cmd = ["/usr/bin/osascript"]
    if lang in ("javascript", "jxa", "js"):
        cmd += ["-l", "JavaScript"]
    cmd += ["-e", script]
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "ok": proc.returncode == 0,
            "layer": "L1_APPLESCRIPT",
            "elapsedMs": round((time.time() - t0) * 1000, 1),
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "exitCode": proc.returncode,
        }
    except Exception as e:
        return {"ok": False, "layer": "L1_APPLESCRIPT", "error": str(e)}


def _run_batch_steps(steps: list, default_app: str, on_error: str, req_id=None, lease_id: str = None):
    results = []
    all_ok = True
    failure_snapshot = None

    for idx, step in enumerate(steps):
        if lease_id:
            LEASE.renew(lease_id)
        if not isinstance(step, dict):
            results.append({"step": idx, "ok": False, "error": "Invalid step object"})
            all_ok = False
            if on_error in ("stop", "rollback"):
                break
            continue
        t0 = time.time()
        st = dict(step)
        if default_app and "app" not in st:
            st["app"] = default_app
        act = st.get("action", "")
        step_app = st.get("app") or st.get("adapter") or ""
        is_step_write = act not in ("sleep_ms", "inspect", "wait_for", "ax_find")
        if act == "adapter" and policy.is_readonly_adapter_action(st.get("adapter_action") or st.get("method", "")):
            is_step_write = False

        ok_pol, err_pol = POLICY.check_app(step_app, is_write=is_step_write)
        if ok_pol and is_step_write:
            ok_pol, err_pol = POLICY.check_step_write_target(act, st)
        if ok_pol and is_step_write:
            ok_pol, err_pol = POLICY.check_rate_limit(is_write=True, app_key=step_app, cost=1)

        if not ok_pol:
            r = {"ok": False, "policy_denied": True, "error": err_pol}
        elif act == "sleep_ms":
            ms = max(0, int(st.get("ms", 100)))
            time.sleep(ms / 1000.0)
            r = {"ok": True, "sleptMs": ms}
        elif act == "inspect":
            r = tool_app_inspect(st)
        elif act == "adapter":
            ad_args = {
                "adapter": st.get("adapter", ""),
                "action": st.get("adapter_action") or st.get("method", ""),
                "params": st.get("params") or {},
            }
            ok_t, err_t = POLICY.check_tool("app_adapter_call", ad_args)
            r = tool_app_adapter_call(ad_args) if ok_t else {"ok": False, "policy_denied": True, "error": err_t}
        elif act == "cdp_eval":
            ok_t, err_t = POLICY.check_tool("app_cdp_eval", st)
            r = tool_app_cdp_eval(st) if ok_t else {"ok": False, "policy_denied": True, "error": err_t}
        elif act == "applescript":
            ok_t, err_t = POLICY.check_tool("app_applescript", st)
            r = tool_app_applescript(st) if ok_t else {"ok": False, "policy_denied": True, "error": err_t}
        else:
            r = _exec_act_unlocked(st, req_id=req_id)

        if r.get("ok") and st.get("expect"):
            exp_ok, exp_err = check_expectation(st["expect"], r)
            if not exp_ok:
                r = {**r, "ok": False, "error": exp_err}

        entry = {"step": idx, "action": act, "elapsedMs": round((time.time() - t0) * 1000, 1), "result": r}
        results.append(entry)
        if step_app and not r.get("policy_denied"):
            POLICY.record_outcome(step_app, bool(r.get("ok")))
        if not r.get("ok"):
            all_ok = False
            if on_error in ("stop", "rollback"):
                if st.get("app"):
                    failure_snapshot = tool_app_inspect({"app": st["app"], "mode": "auto", "compact": True, "limit": 20})
                break

    return all_ok, results, failure_snapshot


def tool_app_batch(args, req_id=None):
    steps = args.get("steps") or []
    on_error = str(args.get("on_error") or ("stop" if args.get("stop_on_error", True) else "continue")).lower()
    restore_focus = bool(args.get("restore_focus", False))
    rollback_steps = args.get("rollback_steps") or []
    default_app = args.get("app") or ""
    if not isinstance(steps, list) or not steps:
        return {"ok": False, "error": "Missing non-empty steps array"}

    needs_lease = any(
        isinstance(s, dict) and s.get("action") not in ("sleep_ms", "inspect", "wait_for", "ax_find")
        and not (s.get("action") == "adapter" and policy.is_readonly_adapter_action(s.get("adapter_action") or s.get("method", "")))
        for s in steps
    )

    def _run_inner(queue_ms=0.0, lease_id: str = None):
        prev_front = WORKER.call("frontmost") if restore_focus else None
        t_all = time.time()
        rollback_results = None
        try:
            all_ok, results, failure_snapshot = _run_batch_steps(steps, default_app, on_error, req_id=req_id, lease_id=lease_id)
            if not all_ok and on_error == "rollback" and rollback_steps:
                _, rollback_results, _ = _run_batch_steps(rollback_steps, default_app, "continue", req_id=req_id, lease_id=lease_id)
        finally:
            if restore_focus and prev_front and prev_front.get("ok") and prev_front.get("name"):
                WORKER.call("focus", {"app": prev_front["name"]})

        out = {
            "ok": all_ok,
            "completed": len(results),
            "total": len(steps),
            "elapsedMs": round((time.time() - t_all) * 1000, 1),
            "queueMs": queue_ms,
            "focus_restored": bool(restore_focus and prev_front and prev_front.get("ok")),
            "steps": results,
        }
        if failure_snapshot is not None:
            out["failure_snapshot"] = failure_snapshot
        if rollback_results is not None:
            out["rollback_steps"] = rollback_results
        return out

    if needs_lease:
        try:
            with LEASE.hold(owner=f"batch:{default_app or 'multi'}") as ls:
                return _run_inner(queue_ms=ls["queue_ms"], lease_id=ls["lease_id"])
        except lease_mod.InputLeaseError as e:
            return {"ok": False, "code": "BUSY", "error": str(e)}
    return _run_inner(queue_ms=0.0, lease_id=None)


def tool_app_list_recipes(_args, _req_id=None):
    return {"ok": True, "recipes_dir": RECIPES_DIR, "recipes": recipe_mod.list_recipes(RECIPES_DIR)}


def tool_app_save_recipe(args, _req_id=None):
    rec = args.get("recipe")
    if not isinstance(rec, dict):
        return {"ok": False, "error": "Missing 'recipe' JSON object"}
    return recipe_mod.save_recipe(
        RECIPES_DIR,
        rec,
        overwrite=bool(args.get("overwrite", False)),
        policy_cfg=POLICY.load(),
        is_readonly_adapter_fn=policy.is_readonly_adapter_action,
    )


def tool_app_run_recipe(args, req_id=None):
    rid = args.get("recipe_id", "")
    params = args.get("params") or {}
    return recipe_mod.run_recipe(
        RECIPES_DIR,
        rid,
        params,
        lambda payload: tool_app_batch(payload, req_id=req_id),
        policy_cfg=POLICY.load(),
        is_readonly_adapter_fn=policy.is_readonly_adapter_action,
    )


def tool_app_reverse_analyze(args, _req_id=None):
    app = args.get("app", "")
    if not app:
        return {"ok": False, "error": "Missing required parameter: app"}
    deep = bool(args.get("deep", False))
    core_probe = WORKER.call("probe", {"app": app})
    if not core_probe.get("ok"):
        return core_probe
    return re_engine.analyze_app(core_probe, deep=deep)


def tool_app_compile_adapter(args, _req_id=None):
    adapter_id = args.get("adapter_id", "")
    code = args.get("code", "")
    overwrite = bool(args.get("overwrite", False))
    res = re_engine.compile_and_register_adapter(ADAPTERS_DIR, adapter_id, code, overwrite=overwrite)
    if not res.get("ok"):
        return res
    loaded = load_adapters(force_reload=True)
    entry = loaded.get(adapter_id)
    if not entry or "meta" not in entry:
        return {"ok": False, "error": f"Compiled file failed hot-load: {entry}", "path": res["path"]}
    return {
        "ok": True,
        "adapter_id": adapter_id,
        "path": res["path"],
        "hot_loaded": True,
        "actions": list(entry["meta"].get("actions", {}).keys()),
    }


def tool_app_audit_tail(args, _req_id=None):
    n = int(args.get("n", 20))
    tool_filter = args.get("tool")
    only_denied = bool(args.get("only_denied", False))
    entries = AUDIT.tail(n=n, tool_filter=tool_filter, only_denied=only_denied)
    return {"ok": True, "audit_file": AUDIT_FILE, "count": len(entries), "entries": entries}


def tool_app_register_hint(_args, _req_id=None):
    return {
        "ok": True,
        "preferred_safe_path": "Use app_save_recipe (confirm=True) + app_run_recipe (SHA-256 verified declarative DSL).",
        "recipes_dir": RECIPES_DIR,
        "adapters_dir": ADAPTERS_DIR,
        "policy_file": POLICY_FILE,
        "audit_file": AUDIT_FILE,
    }


TOOLS = [
    {
        "name": "app_status",
        "description": "Check frontmost app, displays, permissions, persistent worker health & p50/p95 latency, stderr diagnostics, active input lease, security policy, L1 adapters, recipes, and running apps.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "app_probe",
        "description": "4-layer smart router probe for any macOS app; automatically attaches L4 recon hints when no direct L1 interface is exposed.",
        "inputSchema": {
            "type": "object",
            "properties": {"app": {"type": "string"}},
            "required": ["app"],
        },
    },
    {
        "name": "app_inspect",
        "description": "Inspect UI via deep L2 AX semantic snapshot (@gNeM refs + composite subtree text + AXIdentifier) or warm L3 NPU OCR. Defaults to compact=True (~89% fewer tokens), supports pagination, interactive_only, and session-isolated incremental diff=True.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "session_id": {"type": "string", "default": "default"},
                "mode": {"type": "string", "enum": ["auto", "ax", "ocr", "capture"], "default": "auto"},
                "compact": {"type": "boolean", "default": True},
                "diff": {"type": "boolean", "default": False},
                "interactive_only": {"type": "boolean", "default": False},
                "aggregate": {"type": "boolean", "default": True},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 60},
                "level": {"type": "string", "enum": ["accurate", "fast"], "default": "accurate"},
                "filter": {"type": "string"},
                "role": {"type": "string"},
                "depth": {"type": "integer", "default": 6},
                "max": {"type": "integer", "default": 180},
                "lang": {"type": "string", "default": "zh-Hans,en-US"},
                "save_path": {"type": "string"},
            },
        },
    },
    {
        "name": "app_act",
        "description": "Execute semantic or visual action: ax_find (Top-K scored @gNeM refs & locators), click_ref (with STALE_REF check & verification), ax_menu (menu bar path), click_text (allow_ambiguous=False default), ax_set_value, click_xy (restore_cursor=True default), click_image, type, hotkey, scroll, drag, focus, wait_for.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["ax_find", "click_ref", "ax_menu", "click_text", "click_xy", "click_image", "ax_set_value", "type", "hotkey", "scroll", "drag", "focus", "wait_for"],
                },
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "ref": {"type": "string"},
                "menu_path": {"type": "array", "items": {"type": "string"}},
                "match": {"type": "string"},
                "identifier": {"type": "string"},
                "role": {"type": "string"},
                "path_hint": {"type": "string"},
                "top_k": {"type": "integer", "default": 5},
                "allow_ambiguous": {"type": "boolean", "default": False},
                "verify": {"type": "boolean", "default": True},
                "require_change": {"type": "boolean", "default": False},
                "restore_cursor": {"type": "boolean", "default": True},
                "mode": {"type": "string", "enum": ["auto", "ax", "ocr"]},
                "condition": {"type": "string", "enum": ["appear", "disappear"]},
                "require_enabled": {"type": "boolean", "default": False},
                "timeout_ms": {"type": "integer"},
                "interval_ms": {"type": "integer"},
                "template_path": {"type": "string"},
                "threshold": {"type": "number"},
                "x": {"type": "number"}, "y": {"type": "number"},
                "x1": {"type": "number"}, "y1": {"type": "number"},
                "x2": {"type": "number"}, "y2": {"type": "number"},
                "steps": {"type": "integer"}, "duration_ms": {"type": "integer"},
                "dy": {"type": "integer"}, "dx": {"type": "integer"}, "unit": {"type": "string", "enum": ["pixel", "line"]},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "clicks": {"type": "integer"},
                "modifiers": {"type": "array", "items": {"type": "string"}},
                "text": {"type": "string"},
                "enter": {"type": "boolean"},
                "force_paste": {"type": "boolean"},
                "keys": {"type": "string"},
                "focus": {"type": "boolean"},
                "compact": {"type": "boolean", "default": True},
            },
            "required": ["action"],
        },
    },
    {
        "name": "app_batch",
        "description": "Execute a leased atomic multi-step combo with restore_focus, structured expect assertions ({path, op, value}), on_error=stop|continue|rollback, and compact failure snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "on_error": {"type": "string", "enum": ["stop", "continue", "rollback"], "default": "stop"},
                "stop_on_error": {"type": "boolean", "default": True},
                "restore_focus": {"type": "boolean", "default": False},
                "steps": {"type": "array", "items": {"type": "object"}},
                "rollback_steps": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "app_find_image",
        "description": "Locate a textless icon via native Apple Accelerate vDSP SIMD pyramid NCC template matching (~80ms, zero OpenCV).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "template_path": {"type": "string"},
                "threshold": {"type": "number", "default": 0.85},
                "click": {"type": "boolean", "default": False},
                "restore_cursor": {"type": "boolean", "default": True},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "clicks": {"type": "integer", "default": 1},
            },
            "required": ["template_path"],
        },
    },
    {
        "name": "app_adapter_call",
        "description": "Invoke an mtime-cached L1 adapter directly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "adapter": {"type": "string"},
                "action": {"type": "string"},
                "params": {"type": "object"},
                "reload": {"type": "boolean", "default": False},
            },
            "required": ["adapter", "action"],
        },
    },
    {
        "name": "app_cdp_probe",
        "description": "Scan local ports (default 9222-9231) for Electron/Chromium CDP debugging endpoints.",
        "inputSchema": {"type": "object", "properties": {"ports": {"type": "array", "items": {"type": "integer"}}}},
    },
    {
        "name": "app_cdp_eval",
        "description": "Execute JavaScript inside a CDP target page via zero-dependency RFC 6455 WebSocket.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "default": 9222},
                "expression": {"type": "string"},
                "url_filter": {"type": "string"},
                "title_filter": {"type": "string"},
                "await_promise": {"type": "boolean", "default": True},
                "timeout_sec": {"type": "number", "default": 10.0},
            },
            "required": ["expression"],
        },
    },
    {
        "name": "app_applescript",
        "description": "Execute macOS AppleScript or JXA (scanned against blocked sensitive apps).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string"},
                "language": {"type": "string", "enum": ["applescript", "javascript"], "default": "applescript"},
                "timeout_sec": {"type": "number", "default": 10.0},
            },
            "required": ["script"],
        },
    },
    {
        "name": "app_list_recipes",
        "description": "List all saved SHA-256 verified declarative JSON automation recipes in recipes/.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "app_save_recipe",
        "description": "Validate, SHA-256 sign, and save a declarative restricted-DSL JSON recipe into recipes/ (requires confirm=True).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipe": {"type": "object"},
                "overwrite": {"type": "boolean", "default": False},
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["recipe", "confirm"],
        },
    },
    {
        "name": "app_run_recipe",
        "description": "Verify SHA-256 integrity and execute a saved declarative JSON recipe under InputLease & security policy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipe_id": {"type": "string"},
                "params": {"type": "object"},
            },
            "required": ["recipe_id"],
        },
    },
    {
        "name": "app_reverse_analyze",
        "description": "L4 passive interface reconnaissance: open localhost ports, Unix sockets, SQLite DBs, URL schemes, framework stack, XPC & binary flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "deep": {"type": "boolean", "default": False},
            },
            "required": ["app"],
        },
    },
    {
        "name": "app_compile_adapter",
        "description": "Opt-in policy-gated Python L1 adapter compiler (disabled by default; enable via policy.json allow_code_compile=true).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "adapter_id": {"type": "string"},
                "code": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["adapter_id", "code"],
        },
    },
    {
        "name": "app_audit_tail",
        "description": "Read recent structured JSONL audit log entries from logs/audit.jsonl for replay and accountability.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "n": {"type": "integer", "default": 20},
                "tool": {"type": "string"},
                "only_denied": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "app_register_hint",
        "description": "Return declarative recipe, policy, and audit paths.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

HANDLERS = {
    "app_status": tool_app_status,
    "app_probe": tool_app_probe,
    "app_inspect": tool_app_inspect,
    "app_act": tool_app_act,
    "app_batch": tool_app_batch,
    "app_find_image": tool_app_find_image,
    "app_adapter_call": tool_app_adapter_call,
    "app_cdp_probe": tool_app_cdp_probe,
    "app_cdp_eval": tool_app_cdp_eval,
    "app_applescript": tool_app_applescript,
    "app_list_recipes": tool_app_list_recipes,
    "app_save_recipe": tool_app_save_recipe,
    "app_run_recipe": tool_app_run_recipe,
    "app_reverse_analyze": tool_app_reverse_analyze,
    "app_compile_adapter": tool_app_compile_adapter,
    "app_audit_tail": tool_app_audit_tail,
    "app_register_hint": tool_app_register_hint,
}


def send_msg(obj):
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with STDOUT_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _handle_request(req: dict):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return

    if method == "notifications/cancelled":
        cid = params.get("requestId")
        if cid is not None:
            with CANCEL_LOCK:
                CANCELLED_IDS.add(cid)
        return

    if method == "ping":
        send_msg({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or "2024-11-05")
        negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        send_msg({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "gyzh-app-bridge", "version": "3.3.0"},
                "instructions": SERVER_INSTRUCTIONS,
            },
        })
        return

    if method == "tools/list":
        send_msg({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        return

    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        fn = HANDLERS.get(name)
        t0 = time.time()
        if not fn:
            err_body = {"ok": False, "error": f"Unknown tool: {name}"}
            if isinstance(res, dict) and not res.get("policy_denied"):
                layer = res.get("layer")
                target_app = arguments.get("app") or arguments.get("adapter") or ""
                if layer and target_app:
                    ROUTER.record(
                        target_app,
                        str(layer),
                        dt,
                        ok_flag,
                        foreground_required=bool(res.get("foregroundRequired", False)),
                    )
            AUDIT.record(name, arguments, "error", False, 0.0, result_summary=err_body)
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(err_body)}], "isError": True},
            })
            return

        _maybe_sync_policy()
        ok_pol, err_pol = POLICY.check_tool(name, arguments)
        if not ok_pol:
            dt = round((time.time() - t0) * 1000, 1)
            deny_body = {"ok": False, "policy_denied": True, "error": err_pol}
            logger.warning("POLICY_DENY tool=%s app=%s reason=%s", name, arguments.get("app", "-"), err_pol)
            if isinstance(res, dict) and not res.get("policy_denied"):
                layer = res.get("layer")
                target_app = arguments.get("app") or arguments.get("adapter") or ""
                if layer and target_app:
                    ROUTER.record(
                        target_app,
                        str(layer),
                        dt,
                        ok_flag,
                        foreground_required=bool(res.get("foregroundRequired", False)),
                    )
            AUDIT.record(name, arguments, "deny", False, dt, result_summary={"error": err_pol})
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(deny_body, ensure_ascii=False)}], "isError": True},
            })
            return

        try:
            res = fn(arguments, req_id)
            dt = round((time.time() - t0) * 1000, 1)
            if isinstance(res, dict):
                res.setdefault("toolMs", dt)
            ok_flag = bool(res.get("ok")) if isinstance(res, dict) else False
            decision = "deny" if (isinstance(res, dict) and res.get("policy_denied")) else ("allow" if ok_flag else "error")
            if isinstance(res, dict) and not res.get("policy_denied"):
                layer = res.get("layer")
                target_app = arguments.get("app") or arguments.get("adapter") or ""
                if layer and target_app:
                    ROUTER.record(
                        target_app,
                        str(layer),
                        dt,
                        ok_flag,
                        foreground_required=bool(res.get("foregroundRequired", False)),
                    )
            AUDIT.record(
                name,
                arguments,
                decision,
                ok_flag,
                dt,
                session_id=str(arguments.get("session_id") or "default"),
                result_summary={"layer": res.get("layer"), "code": res.get("code"), "error": res.get("error")} if isinstance(res, dict) else None,
            )
            logger.info("tool=%s ok=%s ms=%s app=%s", name, ok_flag, dt, arguments.get("app", "-"))
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                    "isError": not ok_flag,
                },
            })
        except Exception as e:
            dt = round((time.time() - t0) * 1000, 1)
            logger.exception("tool=%s failed: %s", name, e)
            if isinstance(res, dict) and not res.get("policy_denied"):
                layer = res.get("layer")
                target_app = arguments.get("app") or arguments.get("adapter") or ""
                if layer and target_app:
                    ROUTER.record(
                        target_app,
                        str(layer),
                        dt,
                        ok_flag,
                        foreground_required=bool(res.get("foregroundRequired", False)),
                    )
            AUDIT.record(name, arguments, "error", False, dt, result_summary={"error": str(e)})
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(e)})}], "isError": True},
            })
        finally:
            if req_id is not None:
                with CANCEL_LOCK:
                    CANCELLED_IDS.discard(req_id)
        return

    if req_id is not None:
        send_msg({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


def main():
    threading.Thread(target=WORKER.ensure_started, daemon=True).start()
    pool = ThreadPoolExecutor(max_workers=8)
    futures = []
    try:
        for raw in sys.stdin:
            raw = raw.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
            except Exception as e:
                send_msg({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {e}"}})
                continue
            futures = [f for f in futures if not f.done()]
            futures.append(pool.submit(_handle_request, req))
        for fut in futures:
            fut.result()
    finally:
        pool.shutdown(wait=True)


if __name__ == "__main__":
    main()
