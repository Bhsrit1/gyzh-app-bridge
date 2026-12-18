# gyzh-app-bridge

**A zero-dependency, low-latency, 4-layer universal macOS desktop automation exoskeleton (MCP Server).**

Built on a persistent Apple Silicon native Swift worker (`ScreenCaptureKit` + Apple Neural Engine `Vision` OCR + `Accelerate` vDSP SIMD template matching + `AXUIElement` + `CGEvent`) and a pure Python stdlib MCP router (including a built-in RFC 6455 WebSocket CDP client and an L4 auto-reverse-engineering recon & hot-compiler engine).

> Core Philosophy: **If an app exposes an interface, attach to it directly at millisecond speed; if it does not, automatically run reverse-engineering reconnaissance and compile it into a permanent hot-loaded L1 adapter — zero cloud video-streaming fees, minimal tokens, maximum speed.**

---

## Architecture: 4-Layer Smart Routing

```text
Target macOS App
   │
   ▼  app_probe(app)
┌────────────────────────────────────────────────────────────────────────────┐
│ L1  Direct Protocol / API Layer (1–80 ms, silent background, zero mouse)   │
│     • Hot-loaded Python adapters (adapters/*.py, shared persistent worker) │
│     • Zero-dependency RFC 6455 WebSocket CDP JS eval (Electron / Chrome)   │
│     • Native AppleScript / JXA execution                                   │
├────────────────────────────────────────────────────────────────────────────┤
│ L2  macOS Accessibility Semantic Layer (50–100 ms, coordinate-free)        │
│     • AXUIElement semantic tree inspection                                 │
│     • AXPress & no-clipboard AXSetValue direct writes                      │
├────────────────────────────────────────────────────────────────────────────┤
│ L3  Apple Silicon Local Vision & Input Layer (80–500 ms, 0 cloud tokens)   │
│     • ScreenCaptureKit GPU zero-copy window capture (works on occluded UI) │
│     • Persistent warm Apple Vision NPU OCR (Chinese + English accurate)    │
│     • Accelerate vDSP SIMD 2-stage pyramid NCC template matching (icons)   │
│     • CGEvent click (optional restoreCursor), drag, scroll, type, hotkey   │
│     • Atomic single-RPC combo executor (app_batch) + native wait_for       │
├────────────────────────────────────────────────────────────────────────────┤
│ L4  Auto-Reverse-Engineering & Compilation Layer                           │
│     • Automatically triggered when no direct L1 interface is exposed       │
│     • Mines hidden localhost ports, Unix sockets, open SQLite DBs,         │
│       URL schemes, Electron/CEF/Flutter/Unity stack, XPC & binary flags    │
│     • app_compile_adapter validates & hot-loads new L1 adapters live       │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Real-World Benchmarks (Apple Silicon macOS)

| Layer / Operation | Real Measured Latency | Notes |
| :--- | :--- | :--- |
| L1 CDP WebSocket JS Eval | **1.5–2.2 ms** | Zero-dependency stdlib RFC 6455 WebSocket |
| L1 Unix Socket Adapter (`clash_verge`) | **12–17 ms** | Silent background control |
| L1 Native macOS System (`battery` / `clipboard`) | **15–19 ms** | Zero mouse hijack |
| L1/L2 Hybrid Adapter (`telegram.read_messages`) | **75.5 ms** | Background occluded chat read, shared persistent worker |
| L2 AXUIElement Semantic Tree | **61–75 ms** | Structured buttons, text fields, coordinates |
| L3 Accelerate vDSP SIMD Icon Template Match | **80–123 ms** | Zero OpenCV dependency, exact `score=1.0` match |
| L3 ScreenCaptureKit GPU Capture + Warm NPU OCR | **~500 ms** | 147 Chinese+English blocks (32x faster than cold CLI) |
| Atomic 4-Step `app_batch` Combo | **536–636 ms** | Single MCP roundtrip |
| `SIGKILL` Native Worker Auto-Recovery | **97–119 ms** | Transparent automatic worker respawn |

---

## Quick Start (30 Seconds)

### Requirements
- macOS 14+ (Apple Silicon recommended; Intel supported)
- Xcode Command Line Tools (`swiftc`) and built-in `/usr/bin/python3`
- **Zero external Python or Node packages required**

### 1. Clone & Build Native Core
```bash
git clone https://github.com/Bhsrit1/gyzh-app-bridge.git
cd gyzh-app-bridge
./build.sh
```

### 2. Grant macOS Permissions (for L2 & L3)
In **System Settings → Privacy & Security**:
- **Accessibility**: enable your MCP host app (e.g., Antigravity / Claude Desktop / Cursor / Terminal)
- **Screen & System Audio Recording**: enable your MCP host app (restart host once after granting)

*(Note: L1 adapters, CDP WebSocket, AppleScript, and L4 recon work immediately even before granting Screen Recording.)*

### 3. Register in MCP Config
Add to your MCP client configuration (e.g., `~/.gemini/config/mcp_config.json`, Claude Desktop, Cursor):
```json
{
  "mcpServers": {
    "gyzh-app-bridge": {
      "command": "/usr/bin/python3",
      "args": ["/ABSOLUTE/PATH/TO/gyzh-app-bridge/src/mcp_server.py"]
    }
  }
}
```

### 4. Run Full 9-Point Self-Test Suite
```bash
python3 tests/verify_v2.py
```

---

## Included 13 MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `app_status` | Permissions, persistent Swift worker PID/warm-up state, hot-loaded L1 adapters, running apps |
| `app_probe` | 4-layer smart router; automatically attaches L4 recon when no direct L1 API is exposed |
| `app_inspect` | Extract L2 AX tree, warm L3 NPU OCR text+coordinates, or save GPU window snapshot (`mode="capture"`) |
| `app_act` | `click_text`, `click_xy`, `click_image`, `ax_set_value`, `type`, `hotkey`, `scroll`, `drag`, `focus`, `wait_for` |
| `app_batch` | Single-RPC atomic multi-step combo (mixes UI actions, `wait_for`, `adapter`, `cdp_eval`, `applescript`) |
| `app_find_image` | Native Apple `Accelerate` vDSP pyramid NCC icon locator (optional auto-click) |
| `app_adapter_call` | Call any hot-loaded L1 plugin in `adapters/` directly |
| `app_cdp_probe` | Scan local Electron/Chromium CDP debugging ports and list open tabs |
| `app_cdp_eval` | Execute JavaScript directly inside any CDP tab via zero-dependency WebSocket |
| `app_applescript` | Run AppleScript or JXA (JavaScript for Automation) |
| `app_reverse_analyze` | L4 auto-RE recon: hidden localhost ports, Unix sockets, SQLite DBs, URL schemes, framework & binary flags |
| `app_compile_adapter` | AST-validate, atomically write, and hot-load a new L1 adapter into `adapters/` with zero restart |
| `app_register_hint` | Return hot-load adapter contract and example path |

---

## Built-In L1 Adapters (`adapters/`)

- `clash_verge.py`: Direct Unix Socket control of Clash Verge / mihomo (`CLASH_VERGE_SOCK`, `CLASH_PRIMARY_GROUP` env overrides)
- `telegram.py`: Silent background control of native macOS Telegram (read chats/unread counts/full messages, switch chats via `AXPress` or `tg://`, draft/send with `confirm=True` safety guard)
- `macos_system.py`: Clipboard get/set, native notifications with sound, Finder front path/selection/reveal, Apple Notes, battery & volume
- `browser_cdp.py`: Unified control of regular Google Chrome / Microsoft Edge (AppleScript) + multi-port CDP debug instances (`cdp_tabs`, `cdp_read_text`, `cdp_eval`, `cdp_open_url`)

### Writing Your Own Hot-Loaded L1 Adapter
Drop any `<name>.py` into `adapters/` (or pass it to `app_compile_adapter`):
```python
ADAPTER_META = {
    "id": "my_app",
    "match_apps": ["my app", "com.example.myapp"],
    "layer": "L1_LOCAL_RPC",
    "description": "Millisecond direct control of MyApp.",
    "actions": {"ping": "Health check."},
}

def run(action: str, params: dict, ctx: dict = None) -> dict:
    # Optional ctx provides shared persistent worker: ctx["core"], ctx["cdp_eval"], ctx["applescript"]
    if action == "ping":
        return {"ok": True, "pong": True}
    return {"ok": False, "error": f"Unknown action: {action}"}
```
Hot-loaded automatically on the very next tool call — no restart required.

---

## License

MIT
