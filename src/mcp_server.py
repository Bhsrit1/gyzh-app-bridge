#!/usr/bin/env python3
"""
gyzh-app-bridge v3.0.0: Low-Latency Modular macOS Automation MCP Server.
Zero external Python dependencies (pure stdlib JSON-RPC 2.0 + concurrent dispatch).

Modules:
  - worker.py   : Persistent native Swift core (`gyzh-mac-core serve`) + crash auto-recovery
  - cdp.py      : Zero-dependency RFC 6455 WebSocket CDP scanner & JS evaluator
  - policy.py   : Per-app allowlist/blocklist, confirmation gates & sliding-window rate limiter
  - compact.py  : Model-oriented compact @eN DSL view, pagination & incremental diff (~85-90% token reduction)
  - recipe.py   : Declarative restricted-DSL JSON recipes (zero arbitrary code execution)
  - re_engine.py: L4 interface reconnaissance & optional adapter validation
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

import cdp
import compact
import policy
import re_engine
import recipe as recipe_mod
from worker import CORE_BIN, LOGS_DIR, CoreWorker, logger

ADAPTERS_DIR = os.path.join(ROOT_DIR, "adapters")
RECIPES_DIR = os.path.join(ROOT_DIR, "recipes")
POLICY_FILE = os.path.join(ROOT_DIR, "policy.json")

WORKER = CoreWorker(CORE_BIN)
POLICY = policy.PolicyEngine(POLICY_FILE)
SNAPSHOTS = compact.SnapshotStore()
STDOUT_LOCK = threading.Lock()


# =============================================================================
# L1 Hot-Loaded Adapter Registry
# =============================================================================
def load_adapters():
    registry = {}
    if not os.path.isdir(ADAPTERS_DIR):
        return registry
    for fname in sorted(os.listdir(ADAPTERS_DIR)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        path = os.path.join(ADAPTERS_DIR, fname)
        mod_name = f"gyzh_adapter_{fname[:-3]}"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            meta = getattr(mod, "ADAPTER_META", None)
            run_fn = getattr(mod, "run", None)
            if isinstance(meta, dict) and callable(run_fn):
                registry[meta["id"]] = {"meta": meta, "run": run_fn, "file": path}
        except Exception as e:
            registry[fname[:-3]] = {"error": str(e), "file": path}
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
# Non-Blocking Wait Helper (Yields Worker Lock Between Polls!)
# =============================================================================
def _wait_for_nonblocking(args: dict) -> dict:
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
        polls += 1
        found = None
        found_layer = ""

        if mode in ("auto", "ax") and app:
            ax = WORKER.call("ax-find", {"app": app, "match": match, "role": args.get("role"), "topK": 1}, timeout=8.0)
            if ax.get("ok") and ax.get("candidates"):
                found = ax["candidates"][0]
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
            return {"ok": False, "error": f"Timeout waiting for '{match}' to {condition}", "polls": polls, "elapsedMs": elapsed_ms}
        time.sleep(interval_ms / 1000.0)


# =============================================================================
# Tool Implementations
# =============================================================================
def tool_app_status(_args):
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
    recipes = [{"id": r["id"], "app": r.get("app", ""), "steps": r.get("steps_count", 0)} for r in recipe_mod.list_recipes(RECIPES_DIR) if "error" not in r]
    return {
        "ok": True,
        "version": "3.0.0",
        "frontmost": front if front.get("ok") else None,
        "worker": ping,
        "permissions": perms,
        "policy": {
            "mode": pol["mode"],
            "allow_code_compile": pol["allow_code_compile"],
            "max_write_actions_per_minute": pol["max_write_actions_per_minute"],
            "blocked_apps_count": len(pol.get("blocked_apps") or []),
            "allowed_apps_count": len(pol.get("allowed_apps") or []),
        },
        "l1_adapters": adapters,
        "declarative_recipes": recipes,
        "running_apps": apps.get("apps", []) if apps.get("ok") else [],
    }


def tool_app_probe(args):
    app = args.get("app", "")
    if not app:
        return {"ok": False, "error": "Missing required parameter: app"}
    core_probe = WORKER.call("probe", {"app": app})
    bundle_id = core_probe.get("bundleId", "") if core_probe.get("ok") else ""
    aid, aentry = match_adapter(app, bundle_id)

    channels = []
    recommended = "L4_NEED_RE"

    if aid:
        channels.append({"layer": "L1_ADAPTER", "adapter_id": aid, "actions": list(aentry["meta"]["actions"].keys())})
        recommended = "L1_ADAPTER"

    if core_probe.get("ok"):
        if core_probe.get("isElectronOrCEF"):
            channels.append({"layer": "L1_CDP_CANDIDATE", "note": "Electron/CEF app: attach via app_cdp_probe / app_cdp_eval"})
            if recommended == "L4_NEED_RE":
                recommended = "L1_CDP_CANDIDATE"
        if core_probe.get("hasAppleScriptDictionary"):
            channels.append({"layer": "L1_APPLESCRIPT", "note": "Exposes .sdef AppleScript dictionary"})
            if recommended == "L4_NEED_RE":
                recommended = "L1_APPLESCRIPT"
        if core_probe.get("axSampleCount", 0) >= 3:
            channels.append({"layer": "L2_AX_SEMANTIC", "sample_nodes": core_probe.get("axSampleCount", 0)})
            if recommended in ("L4_NEED_RE", "L1_CDP_CANDIDATE"):
                recommended = "L2_AX_SEMANTIC"
        if core_probe.get("windows"):
            channels.append({"layer": "L3_NPU_OCR_AND_TEMPLATE", "window_count": len(core_probe.get("windows", []))})
            if recommended == "L4_NEED_RE":
                recommended = "L3_NPU_OCR_AND_TEMPLATE"

    auto_re = None
    has_direct_l1 = any(c["layer"] in ("L1_ADAPTER", "L1_APPLESCRIPT") for c in channels)
    if core_probe.get("ok") and not has_direct_l1:
        auto_re = re_engine.analyze_app(core_probe, deep=False)

    return {
        "ok": True,
        "app": app,
        "recommended_layer": recommended,
        "has_direct_l1": has_direct_l1,
        "available_channels": channels,
        "auto_re_recon": auto_re,
        "probe_detail": core_probe,
    }


def tool_app_inspect(args):
    app = args.get("app")
    mode = args.get("mode", "auto")
    text_filter = args.get("filter")
    window_title = args.get("window_title")
    use_compact = bool(args.get("compact", True))
    use_diff = bool(args.get("diff", False))
    offset = int(args.get("offset", 0))
    limit = int(args.get("limit", 60))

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
        if res.get("ok") and (res.get("count", 0) > 0 or mode == "ax"):
            return compact.pack_inspect_response(
                "L2_AX_TREE", res, app=app, compact=use_compact, diff=use_diff, offset=offset, limit=limit, store=SNAPSHOTS
            )

    res = WORKER.call("ocr", {
        "app": app,
        "windowTitle": window_title,
        "lang": args.get("lang", "zh-Hans,en-US"),
        "level": args.get("level", "accurate"),
        "filter": text_filter,
        "savePath": args.get("save_path"),
    }, timeout=30.0)
    return compact.pack_inspect_response(
        "L3_NPU_OCR", res, app=app or "screen", compact=use_compact, diff=use_diff, offset=offset, limit=limit, store=SNAPSHOTS
    )


def tool_app_find_image(args):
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
            "x": res["cx"],
            "y": res["cy"],
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "restoreCursor": bool(args.get("restore_cursor", False)),
        })
        res["click"] = clk
    return {"ok": res.get("ok", False), "layer": "L3_ACCELERATE_TEMPLATE", "data": res}


def tool_app_act(args):
    action = args.get("action", "click_text")
    app = args.get("app")

    if action == "focus":
        return WORKER.call("focus", {"app": app})

    if action == "ax_find":
        res = WORKER.call("ax-find", {
            "app": app,
            "match": str(args.get("match", "")),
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
            }
        return res

    if action == "click_ref":
        ref = str(args.get("ref", ""))
        if not ref:
            return {"ok": False, "error": "Missing ref (e.g. '@e1')"}
        return WORKER.call("ax-act-ref", {
            "ref": ref,
            "op": "press",
            "verify": bool(args.get("verify", True)),
            "restoreCursor": bool(args.get("restore_cursor", False)),
        })

    if action == "click_xy":
        if app and args.get("focus", False):
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("click", {
            "x": float(args["x"]),
            "y": float(args["y"]),
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "modifiers": args.get("modifiers") or [],
            "restoreCursor": bool(args.get("restore_cursor", False)),
        })

    if action == "drag":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("drag", {
            "x1": float(args["x1"]), "y1": float(args["y1"]),
            "x2": float(args["x2"]), "y2": float(args["y2"]),
            "steps": int(args.get("steps", 16)),
            "durationMs": int(args.get("duration_ms", 240)),
        })

    if action == "scroll":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.04)
        p = {"dy": int(args.get("dy", -300)), "dx": int(args.get("dx", 0))}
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
            })
        return WORKER.call("ax-set-value", {
            "app": app,
            "match": args.get("match", ""),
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
            "text": str(args.get("text", "")),
            "enter": bool(args.get("enter", False)),
            "forcePaste": bool(args.get("force_paste", False)),
        })

    if action == "hotkey":
        if app:
            WORKER.call("focus", {"app": app})
            time.sleep(0.05)
        return WORKER.call("hotkey", {"keys": str(args.get("keys", ""))})

    if action == "wait_for":
        return _wait_for_nonblocking(args)

    if action == "click_image":
        return tool_app_find_image({**args, "click": True})

    if action == "click_text":
        match = str(args.get("match", ""))
        if not match:
            return {"ok": False, "error": "Missing match"}
        prefer = args.get("mode", "auto")
        if prefer in ("auto", "ax") and app:
            ax_res = WORKER.call("ax-press", {
                "app": app,
                "match": match,
                "role": args.get("role"),
                "pathHint": args.get("path_hint"),
                "allowAmbiguous": bool(args.get("allow_ambiguous", True)),
                "verify": bool(args.get("verify", True)),
                "restoreCursor": bool(args.get("restore_cursor", False)),
            })
            if ax_res.get("ok"):
                return {"ok": True, "layer": "L2_AX_SEMANTIC", "result": ax_res}
            if ax_res.get("ambiguous"):
                return {"ok": False, "layer": "L2_AX_AMBIGUOUS", **ax_res}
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
            "x": hit["cx"], "y": hit["cy"],
            "button": args.get("button", "left"),
            "clicks": int(args.get("clicks", 1)),
            "restoreCursor": bool(args.get("restore_cursor", False)),
        })
        return {"ok": clk.get("ok", False), "layer": "L3_NPU_OCR_CLICK", "matched": hit, "click": clk}

    return {"ok": False, "error": f"Unknown action: {action}"}


def tool_app_adapter_call(args):
    adapter_id = args.get("adapter", "")
    action = args.get("action", "")
    params = args.get("params") or {}
    adapters = load_adapters()
    entry = adapters.get(adapter_id)
    if not entry or "run" not in entry:
        return {"ok": False, "error": f"Adapter not found: {adapter_id}", "available": list(adapters.keys())}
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


def tool_app_cdp_probe(args):
    ports = args.get("ports")
    ports = [int(p) for p in ports] if isinstance(ports, list) and ports else None
    found = cdp.scan_cdp_ports(ports)
    return {"ok": True, "count": len(found), "endpoints": found}


def tool_app_cdp_eval(args):
    return cdp.eval_cdp(args)


def tool_app_applescript(args):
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


def _check_expectation(expect: dict, step_result: dict) -> tuple:
    if not isinstance(expect, dict) or not expect:
        return True, None
    blob = json.dumps(step_result, ensure_ascii=False)
    if "contains" in expect and str(expect["contains"]) not in blob:
        return False, f"Expectation failed: result did not contain '{expect['contains']}'"
    if "not_contains" in expect and str(expect["not_contains"]) in blob:
        return False, f"Expectation failed: result unexpectedly contained '{expect['not_contains']}'"
    return True, None


def tool_app_batch(args):
    steps = args.get("steps") or []
    stop_on_error = bool(args.get("stop_on_error", True))
    restore_focus = bool(args.get("restore_focus", False))
    default_app = args.get("app")
    if not isinstance(steps, list) or not steps:
        return {"ok": False, "error": "Missing non-empty steps array"}

    prev_front = WORKER.call("frontmost") if restore_focus else None
    t_all = time.time()
    results = []
    all_ok = True
    failure_snapshot = None

    try:
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                results.append({"step": idx, "ok": False, "error": "Invalid step object"})
                all_ok = False
                if stop_on_error:
                    break
                continue
            t0 = time.time()
            st = dict(step)
            if default_app and "app" not in st:
                st["app"] = default_app
            act = st.get("action", "")

            # Enforce per-step security policy
            ok_pol, err_pol = POLICY.check_app(st.get("app", ""), is_write=(act not in ("sleep_ms", "inspect", "wait_for", "ax_find")))
            if not ok_pol:
                r = {"ok": False, "error": err_pol}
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
                r = tool_app_adapter_call(ad_args) if ok_t else {"ok": False, "error": err_t}
            elif act == "cdp_eval":
                ok_t, err_t = POLICY.check_tool("app_cdp_eval", st)
                r = tool_app_cdp_eval(st) if ok_t else {"ok": False, "error": err_t}
            elif act == "applescript":
                ok_t, err_t = POLICY.check_tool("app_applescript", st)
                r = tool_app_applescript(st) if ok_t else {"ok": False, "error": err_t}
            else:
                r = tool_app_act(st)

            if r.get("ok") and st.get("expect"):
                exp_ok, exp_err = _check_expectation(st["expect"], r)
                if not exp_ok:
                    r = {**r, "ok": False, "error": exp_err}

            entry = {"step": idx, "action": act, "elapsedMs": round((time.time() - t0) * 1000, 1), "result": r}
            results.append(entry)
            if not r.get("ok"):
                all_ok = False
                if stop_on_error:
                    if st.get("app"):
                        failure_snapshot = tool_app_inspect({"app": st["app"], "mode": "auto", "compact": True, "limit": 20})
                    break
    finally:
        if restore_focus and prev_front and prev_front.get("ok") and prev_front.get("name"):
            WORKER.call("focus", {"app": prev_front["name"]})

    out = {
        "ok": all_ok,
        "completed": len(results),
        "total": len(steps),
        "elapsedMs": round((time.time() - t_all) * 1000, 1),
        "focus_restored": bool(restore_focus and prev_front and prev_front.get("ok")),
        "steps": results,
    }
    if failure_snapshot is not None:
        out["failure_snapshot"] = failure_snapshot
    return out


def tool_app_list_recipes(_args):
    return {"ok": True, "recipes_dir": RECIPES_DIR, "recipes": recipe_mod.list_recipes(RECIPES_DIR)}


def tool_app_save_recipe(args):
    rec = args.get("recipe")
    if not isinstance(rec, dict):
        return {"ok": False, "error": "Missing 'recipe' JSON object"}
    return recipe_mod.save_recipe(RECIPES_DIR, rec, overwrite=bool(args.get("overwrite", False)))


def tool_app_run_recipe(args):
    rid = args.get("recipe_id", "")
    params = args.get("params") or {}
    return recipe_mod.run_recipe(RECIPES_DIR, rid, params, tool_app_batch)


def tool_app_reverse_analyze(args):
    app = args.get("app", "")
    if not app:
        return {"ok": False, "error": "Missing required parameter: app"}
    deep = bool(args.get("deep", False))
    core_probe = WORKER.call("probe", {"app": app})
    if not core_probe.get("ok"):
        return core_probe
    return re_engine.analyze_app(core_probe, deep=deep)


def tool_app_compile_adapter(args):
    adapter_id = args.get("adapter_id", "")
    code = args.get("code", "")
    overwrite = bool(args.get("overwrite", False))
    res = re_engine.compile_and_register_adapter(ADAPTERS_DIR, adapter_id, code, overwrite=overwrite)
    if not res.get("ok"):
        return res
    loaded = load_adapters()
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


def tool_app_register_hint(_args):
    return {
        "ok": True,
        "preferred_safe_path": "Use app_save_recipe + app_run_recipe (declarative JSON DSL in recipes/, zero arbitrary code execution).",
        "recipes_dir": RECIPES_DIR,
        "adapters_dir": ADAPTERS_DIR,
        "policy_file": POLICY_FILE,
        "example_adapter": os.path.join(ADAPTERS_DIR, "clash_verge.py"),
    }


TOOLS = [
    {
        "name": "app_status",
        "description": "Check frontmost app, permissions, persistent Swift worker health, active security policy, hot-loaded L1 adapters, declarative recipes, and running apps.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "app_probe",
        "description": "4-layer smart router probe for any macOS app; automatically includes L4 recon hints when no direct L1 interface is exposed.",
        "inputSchema": {
            "type": "object",
            "properties": {"app": {"type": "string", "description": "App name, bundle ID, or PID"}},
            "required": ["app"],
        },
    },
    {
        "name": "app_inspect",
        "description": "Inspect UI via deep L2 AX semantic snapshot (@eN refs + composite subtree text) or warm L3 NPU OCR. Defaults to compact=True (~85-90% fewer tokens), supports pagination (offset/limit), interactive_only, and incremental diff=True.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "window_title": {"type": "string"},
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
        "description": "Execute semantic or visual action: ax_find (Top-K scored candidates with @eN refs), click_ref (2ms handle press + verify), click_text (disambiguated L2 AX -> L3 OCR), ax_set_value (no-clipboard write + verify), click_xy, click_image, type, hotkey, scroll, drag, focus, wait_for (non-blocking).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["ax_find", "click_ref", "click_text", "click_xy", "click_image", "ax_set_value", "type", "hotkey", "scroll", "drag", "focus", "wait_for"],
                },
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "ref": {"type": "string", "description": "Cached AX handle from app_inspect or ax_find (e.g. '@e1')"},
                "match": {"type": "string"},
                "role": {"type": "string"},
                "path_hint": {"type": "string", "description": "Ancestor path substring to disambiguate AX matches"},
                "top_k": {"type": "integer", "default": 5},
                "allow_ambiguous": {"type": "boolean", "default": True},
                "verify": {"type": "boolean", "default": True},
                "restore_cursor": {"type": "boolean", "default": False},
                "mode": {"type": "string", "enum": ["auto", "ax", "ocr"]},
                "condition": {"type": "string", "enum": ["appear", "disappear"]},
                "timeout_ms": {"type": "integer"},
                "interval_ms": {"type": "integer"},
                "template_path": {"type": "string"},
                "threshold": {"type": "number"},
                "x": {"type": "number"}, "y": {"type": "number"},
                "x1": {"type": "number"}, "y1": {"type": "number"},
                "x2": {"type": "number"}, "y2": {"type": "number"},
                "steps": {"type": "integer"}, "duration_ms": {"type": "integer"},
                "dy": {"type": "integer"}, "dx": {"type": "integer"},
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
        "description": "Execute a multi-step combo in a single RPC with optional restore_focus, per-step expect assertions, and compact failure snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "stop_on_error": {"type": "boolean", "default": True},
                "restore_focus": {"type": "boolean", "default": False},
                "steps": {"type": "array", "items": {"type": "object"}},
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
                "restore_cursor": {"type": "boolean", "default": False},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "clicks": {"type": "integer", "default": 1},
            },
            "required": ["template_path"],
        },
    },
    {
        "name": "app_adapter_call",
        "description": "Invoke a hot-loaded L1 native adapter directly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "adapter": {"type": "string"},
                "action": {"type": "string"},
                "params": {"type": "object"},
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
        "description": "Execute macOS AppleScript or JXA.",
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
        "description": "List all saved declarative JSON automation recipes in recipes/ (safe restricted DSL, zero arbitrary code).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "app_save_recipe",
        "description": "Validate and save a reusable declarative JSON recipe into recipes/ (preferred over arbitrary code compilation).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipe": {"type": "object", "description": "{id, app, description, params, restore_focus, steps}"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["recipe"],
        },
    },
    {
        "name": "app_run_recipe",
        "description": "Execute a saved declarative JSON recipe with parameter interpolation and security policy enforcement.",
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
        "description": "L4 interface reconnaissance: inspects open localhost ports, Unix sockets, SQLite DBs, URL schemes, framework stack, XPC, and (deep=True) binary flags.",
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
        "description": "Opt-in policy-gated Python L1 adapter compiler (disabled by default; enable via policy.json allow_code_compile=true or GYZH_ALLOW_CODE_COMPILE=1).",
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
        "name": "app_register_hint",
        "description": "Return declarative recipe and adapter authoring guidelines plus active policy path.",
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

    if method == "initialize":
        send_msg({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "gyzh-app-bridge", "version": "3.0.0"},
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
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"Unknown tool: {name}"})}], "isError": True},
            })
            return

        ok_pol, err_pol = POLICY.check_tool(name, arguments)
        if not ok_pol:
            logger.warning("POLICY_DENY tool=%s app=%s reason=%s", name, arguments.get("app", "-"), err_pol)
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "policy_denied": True, "error": err_pol}, ensure_ascii=False)}]},
            })
            return

        try:
            res = fn(arguments)
            dt = round((time.time() - t0) * 1000, 1)
            logger.info("tool=%s ok=%s ms=%s app=%s", name, res.get("ok"), dt, arguments.get("app", "-"))
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
            })
        except Exception as e:
            logger.exception("tool=%s failed: %s", name, e)
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(e)})}], "isError": True},
            })
        return

    if req_id is not None:
        send_msg({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


def main():
    threading.Thread(target=WORKER.ensure_started, daemon=True).start()
    pool = ThreadPoolExecutor(max_workers=6)
    futures = []
    try:
        for raw in sys.stdin:
            raw = raw.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
            except Exception:
                continue
            futures = [f for f in futures if not f.done()]
            futures.append(pool.submit(_handle_request, req))
        for fut in futures:
            fut.result()
    finally:
        pool.shutdown(wait=True)


if __name__ == "__main__":
    main()
