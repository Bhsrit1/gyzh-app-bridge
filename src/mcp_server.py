#!/usr/bin/env python3
"""
gyzh-app-bridge v2.0: Company-grade 4-Layer Universal macOS App Control MCP Server.
Zero external Python dependencies (pure stdlib JSON-RPC 2.0 + RFC 6455 WebSocket).

Architecture:
  - Persistent native Swift worker (`gyzh-mac-core serve`) with automatic crash recovery
    and background Apple Neural Engine (Vision) model warm-up (cuts OCR from 16s -> ~200ms).
  - L1: Hot-loaded native adapters (`adapters/*.py`) + CDP WebSocket JS eval + AppleScript/JXA
  - L2: macOS Accessibility (AXUIElement) semantic UI tree, AXPress & AXSetValue
  - L3: ScreenCaptureKit GPU zero-copy capture + warm NPU OCR + Accelerate vDSP template matching + CGEvent
  - L4: Reverse-engineering compilation workflow -> drop `.py` in `adapters/` for instant L1 upgrade
"""
import atexit
import base64
import hashlib
import importlib.util
import inspect
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)
import re_engine

CORE_BIN = os.path.join(ROOT_DIR, "native", "gyzh-mac-core")
ADAPTERS_DIR = os.path.join(ROOT_DIR, "adapters")
LOGS_DIR = os.path.join(ROOT_DIR, "logs")
os.makedirs(LOGS_DIR, exist_ok=True)

# Rotating audit log (5 MB x 3)
logger = logging.getLogger("gyzh-app-bridge")
logger.setLevel(logging.INFO)
_handler = RotatingFileHandler(
    os.path.join(LOGS_DIR, "bridge.log"), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
)
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
logger.addHandler(_handler)


# =============================================================================
# Persistent Native Swift Worker with Auto-Recovery
# =============================================================================
class CoreWorker:
    def __init__(self):
        self._lock = threading.Lock()
        self._proc = None
        self._req_seq = 0
        self._ready_info = {}
        atexit.register(self.stop)

    def _start_locked(self):
        self._stop_locked()
        self._proc = subprocess.Popen(
            [CORE_BIN, "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        # Wait up to 3s for ready handshake
        rlist, _, _ = select.select([self._proc.stdout], [], [], 3.0)
        if not rlist:
            self._stop_locked()
            raise RuntimeError("gyzh-mac-core serve failed to emit ready banner")
        line = self._proc.stdout.readline().strip()
        self._ready_info = json.loads(line) if line else {}
        logger.info("CoreWorker started pid=%s info=%s", self._proc.pid, self._ready_info)

    def _stop_locked(self):
        if self._proc is not None:
            try:
                if self._proc.poll() is None:
                    try:
                        self._proc.stdin.write('{"id":0,"cmd":"shutdown","params":{}}\n')
                        self._proc.stdin.flush()
                    except Exception:
                        pass
                    self._proc.wait(timeout=1.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            finally:
                self._proc = None

    def ensure_started(self):
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self._start_locked()

    def stop(self):
        with self._lock:
            self._stop_locked()

    def call(self, cmd: str, params: dict = None, timeout: float = 25.0) -> dict:
        params = params or {}
        with self._lock:
            for attempt in range(2):
                try:
                    if self._proc is None or self._proc.poll() is not None:
                        self._start_locked()
                    self._req_seq += 1
                    rid = self._req_seq
                    payload = json.dumps({"id": rid, "cmd": cmd, "params": params}, ensure_ascii=False)
                    self._proc.stdin.write(payload + "\n")
                    self._proc.stdin.flush()

                    rlist, _, _ = select.select([self._proc.stdout], [], [], timeout)
                    if not rlist:
                        logger.warning("CoreWorker timeout on cmd=%s (attempt %d), restarting", cmd, attempt + 1)
                        self._stop_locked()
                        if attempt == 0:
                            continue
                        return {"ok": False, "error": f"Native worker timed out after {timeout}s on {cmd}"}

                    raw = self._proc.stdout.readline()
                    if not raw:
                        logger.warning("CoreWorker EOF on cmd=%s (attempt %d), restarting", cmd, attempt + 1)
                        self._stop_locked()
                        if attempt == 0:
                            continue
                        return {"ok": False, "error": f"Native worker crashed on {cmd}"}
                    return json.loads(raw)
                except Exception as e:
                    logger.exception("CoreWorker error on cmd=%s: %s", cmd, e)
                    self._stop_locked()
                    if attempt == 1:
                        return {"ok": False, "error": str(e)}
            return {"ok": False, "error": "CoreWorker unreachable"}


WORKER = CoreWorker()


# =============================================================================
# Zero-Dependency RFC 6455 WebSocket Client for CDP Evaluation
# =============================================================================
class SimpleCDPWebSocket:
    def __init__(self, ws_url: str, timeout: float = 10.0):
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed unexpectedly")
            buf += chunk
        header, self._leftover = buf.split(b"\r\n\r\n", 1)
        if b"101" not in header.splitlines()[0]:
            raise RuntimeError(f"WebSocket handshake rejected: {header.splitlines()[0]!r}")

    def _read_exact(self, n: int) -> bytes:
        while len(self._leftover) < n:
            chunk = self.sock.recv(max(4096, n - len(self._leftover)))
            if not chunk:
                raise EOFError("WebSocket closed")
            self._leftover += chunk
        out, self._leftover = self._leftover[:n], self._leftover[n:]
        return out

    def send_text(self, text: str):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        length = len(data)
        header = bytearray([0x81])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        fragments = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x8:  # close
                raise EOFError("WebSocket close frame")
            if opcode == 0x9:  # ping -> pong
                self._send_pong(payload)
                continue
            if opcode == 0xA:  # pong
                continue
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", "replace")

    def _send_pong(self, payload: bytes):
        mask = os.urandom(4)
        header = bytes([0x8A, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(header + masked)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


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


def scan_cdp_ports(ports=None):
    ports = ports or list(range(9222, 9232))
    found = []
    for p in ports:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/version", timeout=0.25) as resp:
                ver = json.loads(resp.read().decode("utf-8", "ignore"))
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/list", timeout=0.25) as resp:
                tabs = json.loads(resp.read().decode("utf-8", "ignore"))
            found.append({
                "port": p,
                "browser": ver.get("Browser", ""),
                "tabs": [
                    {
                        "id": t.get("id", ""),
                        "title": t.get("title", ""),
                        "url": t.get("url", ""),
                        "type": t.get("type", ""),
                        "wsUrl": t.get("webSocketDebuggerUrl", ""),
                    }
                    for t in tabs[:20]
                ],
            })
        except Exception:
            pass
    return found


# =============================================================================
# Tool Implementations
# =============================================================================
def tool_app_status(_args):
    perms = WORKER.call("permissions")
    ping = WORKER.call("ping")
    apps = WORKER.call("list-apps")
    adapters = {
        aid: {
            "layer": e["meta"]["layer"],
            "description": e["meta"]["description"],
            "actions": list(e["meta"]["actions"].keys()),
            "file": e["file"],
        }
        for aid, e in load_adapters().items()
        if "meta" in e
    }
    return {
        "ok": True,
        "version": "2.5.0",
        "core_binary": CORE_BIN,
        "worker": ping,
        "permissions": perms,
        "l1_adapters": adapters,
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
            channels.append({"layer": "L1_APPLESCRIPT", "note": "Exposes .sdef AppleScript dictionary (use app_applescript)"})
            if recommended == "L4_NEED_RE":
                recommended = "L1_APPLESCRIPT"
        if core_probe.get("axSampleCount", 0) >= 3:
            channels.append({"layer": "L2_AX_TREE", "sample_nodes": core_probe.get("axSampleCount", 0)})
            if recommended in ("L4_NEED_RE", "L1_CDP_CANDIDATE"):
                recommended = "L2_AX_TREE"
        if core_probe.get("windows"):
            channels.append({"layer": "L3_NPU_OCR_AND_TEMPLATE", "window_count": len(core_probe.get("windows", []))})
            if recommended == "L4_NEED_RE":
                recommended = "L3_NPU_OCR_AND_TEMPLATE"

    auto_re = None
    # Core rule: if no exposed L1 interface (adapter / AppleScript / CDP) is directly ready,
    # automatically trigger fast L4 reverse-engineering reconnaissance so low-latency vectors surface immediately.
    has_direct_l1 = any(c["layer"] in ("L1_ADAPTER", "L1_APPLESCRIPT") for c in channels)
    if core_probe.get("ok") and not has_direct_l1:
        auto_re = re_engine.analyze_app(core_probe, deep=False)
        if auto_re.get("vectors"):
            best_layer = auto_re["best_vector"]["layer"]
            if recommended in ("L4_NEED_RE", "L3_NPU_OCR_AND_TEMPLATE", "L1_CDP_CANDIDATE"):
                recommended = best_layer

    return {
        "ok": True,
        "app": app,
        "recommended_layer": recommended,
        "has_direct_l1": has_direct_l1,
        "available_channels": channels,
        "auto_re_recon": auto_re,
        "probe_detail": core_probe,
    }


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
    # Hot-verify by loading adapters immediately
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


def tool_app_inspect(args):
    app = args.get("app")
    mode = args.get("mode", "auto")
    text_filter = args.get("filter")
    window_title = args.get("window_title")

    if mode == "capture":
        save_path = args.get("save_path") or os.path.join(LOGS_DIR, f"cap_{int(time.time()*1000)}.png")
        res = WORKER.call("capture", {"app": app, "windowTitle": window_title, "savePath": save_path})
        return {"ok": res.get("ok", False), "layer": "L3_GPU_CAPTURE", "data": res}

    if mode in ("auto", "ax") and app:
        res = WORKER.call("ax-tree", {
            "app": app,
            "depth": int(args.get("depth", 6)),
            "max": int(args.get("max", 120)),
            "filter": text_filter,
            "role": args.get("role"),
        })
        if res.get("ok") and (res.get("count", 0) > 0 or mode == "ax"):
            return {"ok": True, "layer": "L2_AX_TREE", "data": res}

    res = WORKER.call("ocr", {
        "app": app,
        "windowTitle": window_title,
        "lang": args.get("lang", "zh-Hans,en-US"),
        "level": args.get("level", "accurate"),
        "filter": text_filter,
        "savePath": args.get("save_path"),
    }, timeout=30.0)
    return {"ok": res.get("ok", False), "layer": "L3_NPU_OCR", "data": res}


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
        })
        res["click"] = clk
    return {"ok": res.get("ok", False), "layer": "L3_ACCELERATE_TEMPLATE", "data": res}


def tool_app_act(args):
    action = args.get("action", "click_text")
    app = args.get("app")

    if action == "focus":
        return WORKER.call("focus", {"app": app})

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
        return WORKER.call("ax-set-value", {
            "app": app,
            "match": args.get("match", ""),
            "role": args.get("role", "AXTextField"),
            "text": str(args.get("text", "")),
            "enter": bool(args.get("enter", False)),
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
        return WORKER.call("wait-for", {
            "app": app,
            "windowTitle": args.get("window_title"),
            "match": str(args.get("match", "")),
            "mode": args.get("mode", "auto"),
            "condition": args.get("condition", "appear"),
            "timeoutMs": int(args.get("timeout_ms", 5000)),
            "intervalMs": int(args.get("interval_ms", 200)),
        }, timeout=max(10.0, int(args.get("timeout_ms", 5000)) / 1000.0 + 5.0))

    if action == "click_image":
        return tool_app_find_image({**args, "click": True})

    if action == "click_text":
        match = str(args.get("match", ""))
        if not match:
            return {"ok": False, "error": "Missing match"}
        prefer = args.get("mode", "auto")
        if prefer in ("auto", "ax") and app:
            ax_res = WORKER.call("ax-press", {"app": app, "match": match, "role": args.get("role")})
            if ax_res.get("ok"):
                return {"ok": True, "layer": "L2_AX_PRESS", "result": ax_res}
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
                "cdp_eval": tool_app_cdp_eval,
                "applescript": tool_app_applescript,
            }
            return fn(action, params, ctx)
        return fn(action, params)
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tool_app_cdp_probe(args):
    ports = args.get("ports")
    ports = [int(p) for p in ports] if isinstance(ports, list) and ports else None
    found = scan_cdp_ports(ports)
    return {"ok": True, "count": len(found), "endpoints": found}


def tool_app_cdp_eval(args):
    port = int(args.get("port", 9222))
    expression = args.get("expression", "")
    if not expression:
        return {"ok": False, "error": "Missing expression"}
    url_filter = (args.get("url_filter") or "").lower()
    title_filter = (args.get("title_filter") or "").lower()
    await_promise = bool(args.get("await_promise", True))
    timeout = float(args.get("timeout_sec", 10.0))

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2.0) as resp:
            tabs = json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception as e:
        return {"ok": False, "layer": "L1_CDP", "error": f"Cannot reach CDP port {port}: {e}"}

    candidates = [t for t in tabs if t.get("webSocketDebuggerUrl")]
    pages = [t for t in candidates if t.get("type") == "page"]
    pool = pages or candidates

    target = None
    for t in pool:
        u = (t.get("url") or "").lower()
        ti = (t.get("title") or "").lower()
        if url_filter and url_filter not in u:
            continue
        if title_filter and title_filter not in ti:
            continue
        target = t
        break
    if not target:
        return {
            "ok": False, "layer": "L1_CDP",
            "error": "No matching CDP target",
            "available": [{"title": t.get("title"), "url": t.get("url"), "type": t.get("type")} for t in pool[:10]],
        }

    ws = None
    t0 = time.time()
    try:
        ws = SimpleCDPWebSocket(target["webSocketDebuggerUrl"], timeout=timeout)
        ws.send_text(json.dumps({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
        }))
        while True:
            msg = json.loads(ws.recv_text())
            if msg.get("id") == 1:
                res = msg.get("result", {})
                if "exceptionDetails" in res:
                    return {
                        "ok": False, "layer": "L1_CDP",
                        "target": {"title": target.get("title"), "url": target.get("url")},
                        "exception": res["exceptionDetails"],
                    }
                val_obj = res.get("result", {})
                return {
                    "ok": True, "layer": "L1_CDP",
                    "elapsedMs": round((time.time() - t0) * 1000, 1),
                    "target": {"title": target.get("title"), "url": target.get("url")},
                    "type": val_obj.get("type"),
                    "value": val_obj.get("value", val_obj.get("description")),
                }
    except Exception as e:
        return {"ok": False, "layer": "L1_CDP", "error": str(e)}
    finally:
        if ws:
            ws.close()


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


def tool_app_batch(args):
    steps = args.get("steps") or []
    stop_on_error = bool(args.get("stop_on_error", True))
    default_app = args.get("app")
    if not isinstance(steps, list) or not steps:
        return {"ok": False, "error": "Missing non-empty steps array"}

    t_all = time.time()
    results = []
    all_ok = True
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

        if act == "sleep_ms":
            ms = max(0, int(st.get("ms", 100)))
            time.sleep(ms / 1000.0)
            r = {"ok": True, "sleptMs": ms}
        elif act == "adapter":
            r = tool_app_adapter_call({
                "adapter": st.get("adapter", ""),
                "action": st.get("adapter_action") or st.get("method", ""),
                "params": st.get("params") or {},
            })
        elif act == "cdp_eval":
            r = tool_app_cdp_eval(st)
        elif act == "applescript":
            r = tool_app_applescript(st)
        else:
            r = tool_app_act(st)

        entry = {"step": idx, "action": act, "elapsedMs": round((time.time() - t0) * 1000, 1), "result": r}
        results.append(entry)
        if not r.get("ok"):
            all_ok = False
            if stop_on_error:
                break

    return {
        "ok": all_ok,
        "completed": len(results),
        "total": len(steps),
        "elapsedMs": round((time.time() - t_all) * 1000, 1),
        "steps": results,
    }


def tool_app_register_hint(_args):
    return {
        "ok": True,
        "adapters_dir": ADAPTERS_DIR,
        "instructions": (
            "Drop a <name>.py into adapters/ defining ADAPTER_META = {id, match_apps, layer, description, actions} "
            "and def run(action: str, params: dict) -> dict. Automatically hot-loaded on the very next call with zero restart."
        ),
        "example_file": os.path.join(ADAPTERS_DIR, "clash_verge.py"),
    }


TOOLS = [
    {
        "name": "app_status",
        "description": "Check macOS permissions, persistent Swift worker health & Vision ANE warm-up state, all hot-loaded L1 adapters, and running desktop apps.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "app_probe",
        "description": "4-layer smart router probe for any macOS app: detects L1 Adapter / Electron CDP / AppleScript .sdef / L2 AXUIElement tree / L3 GPU Capture + NPU OCR.",
        "inputSchema": {
            "type": "object",
            "properties": {"app": {"type": "string", "description": "App name, bundle ID, or PID"}},
            "required": ["app"],
        },
    },
    {
        "name": "app_inspect",
        "description": "Inspect UI via L2 AXUIElement tree, warm L3 ScreenCaptureKit + Apple Vision NPU OCR (~200ms), or save window/screen PNG snapshot (mode='capture').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "App name or PID (omit for full screen)"},
                "window_title": {"type": "string", "description": "Optional window title substring"},
                "mode": {"type": "string", "enum": ["auto", "ax", "ocr", "capture"], "default": "auto"},
                "level": {"type": "string", "enum": ["accurate", "fast"], "default": "accurate"},
                "filter": {"type": "string", "description": "Optional text filter"},
                "role": {"type": "string", "description": "Optional AX role filter"},
                "depth": {"type": "integer", "default": 6},
                "max": {"type": "integer", "default": 120},
                "lang": {"type": "string", "default": "zh-Hans,en-US"},
                "save_path": {"type": "string", "description": "Optional PNG path to save captured image"},
            },
        },
    },
    {
        "name": "app_act",
        "description": "Execute action on a macOS app: click_text (L2 AXPress -> L3 NPU OCR), click_xy, click_image, ax_set_value (no-clipboard L2 write), type, hotkey, scroll, drag, focus, wait_for.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["click_text", "click_xy", "click_image", "ax_set_value", "type", "hotkey", "scroll", "drag", "focus", "wait_for"],
                },
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "match": {"type": "string", "description": "Text/title for click_text, ax_set_value, or wait_for"},
                "role": {"type": "string"},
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
            },
            "required": ["action"],
        },
    },
    {
        "name": "app_batch",
        "description": "Execute a multi-step atomic combo locally in a single RPC (zero LLM roundtrip between steps). Supports all app_act actions plus sleep_ms, adapter, cdp_eval, applescript.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "Default target app for steps"},
                "stop_on_error": {"type": "boolean", "default": True},
                "steps": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "app_find_image",
        "description": "Locate a textless icon/button in any window via native Apple Accelerate vDSP pyramid NCC template matching (zero OpenCV dependency, ~30ms). Optionally clicks it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "window_title": {"type": "string"},
                "template_path": {"type": "string", "description": "Absolute path to cropped template PNG"},
                "threshold": {"type": "number", "default": 0.85},
                "click": {"type": "boolean", "default": False},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "clicks": {"type": "integer", "default": 1},
            },
            "required": ["template_path"],
        },
    },
    {
        "name": "app_adapter_call",
        "description": "Invoke a hot-loaded L1 native adapter directly (millisecond, zero-UI background execution).",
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
        "description": "Scan local ports (default 9222-9231) for Electron/Chromium CDP debugging endpoints and target pages.",
        "inputSchema": {
            "type": "object",
            "properties": {"ports": {"type": "array", "items": {"type": "integer"}}},
        },
    },
    {
        "name": "app_cdp_eval",
        "description": "Execute arbitrary JavaScript directly inside any Electron/Chromium CDP target page via zero-dependency RFC 6455 WebSocket (millisecond background DOM/API control).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "default": 9222},
                "expression": {"type": "string", "description": "JavaScript expression to evaluate"},
                "url_filter": {"type": "string", "description": "Optional URL substring to pick target tab"},
                "title_filter": {"type": "string", "description": "Optional title substring to pick target tab"},
                "await_promise": {"type": "boolean", "default": True},
                "timeout_sec": {"type": "number", "default": 10.0},
            },
            "required": ["expression"],
        },
    },
    {
        "name": "app_applescript",
        "description": "Execute native macOS AppleScript or JXA (JavaScript for Automation) to control Finder, Safari, Mail, Notes, Music, System Events, etc. at L1 speed.",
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
        "name": "app_reverse_analyze",
        "description": "L4 Auto-Reverse-Engineering Recon for any closed macOS app without public APIs: mines hidden localhost ports, Unix sockets, open SQLite DBs, URL schemes, Electron/CEF/Flutter/Unity stack, XPC services, and (when deep=True) hidden binary localhost RPCs & debug flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "App name, bundle ID, or PID"},
                "deep": {"type": "boolean", "default": False, "description": "Set true to scan main executable binary for hidden localhost endpoints and CLI debug flags"},
            },
            "required": ["app"],
        },
    },
    {
        "name": "app_compile_adapter",
        "description": "Validate, atomically write, and hot-load a new L1 Adapter (.py) into adapters/ so a reverse-engineered app is permanently upgraded to millisecond L1 control with zero restart.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "adapter_id": {"type": "string", "description": "Lowercase snake_case adapter ID (e.g. wechat, doubao)"},
                "code": {"type": "string", "description": "Complete Python source defining ADAPTER_META and def run(action, params, ctx=None)"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["adapter_id", "code"],
        },
    },
    {
        "name": "app_register_hint",
        "description": "Get hot-load L1 adapter specification to permanently compile newly reverse-engineered apps into L1.",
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
    "app_reverse_analyze": tool_app_reverse_analyze,
    "app_compile_adapter": tool_app_compile_adapter,
    "app_register_hint": tool_app_register_hint,
}


def send_msg(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    # Pre-launch persistent Swift worker in background thread so Vision ANE warms up immediately
    # without delaying MCP initialize handshake by even 1 millisecond.
    threading.Thread(target=WORKER.ensure_started, daemon=True).start()

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except Exception:
            continue

        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            continue

        if method == "initialize":
            send_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "gyzh-app-bridge", "version": "2.5.0"},
                },
            })
        elif method == "tools/list":
            send_msg({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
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
            else:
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
        elif req_id is not None:
            send_msg({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


if __name__ == "__main__":
    main()
