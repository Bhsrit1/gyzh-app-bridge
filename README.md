# gyzh-app-bridge

**A zero-dependency, low-latency local macOS automation MCP server for AI agents.**

Built with a persistent Apple Silicon native Swift worker (`AXUIElement` + `ScreenCaptureKit` + Apple Vision NPU OCR + `Accelerate` vDSP template matching + `CGEvent`) and a modular, concurrent pure-Python stdlib MCP server.

### Design Philosophy
- **Semantic-first, vision-fallback**: Prioritize direct local APIs (L1) and deep macOS Accessibility semantics (L2: `@eN` refs, composite subtree text, scored disambiguation, post-action verification) before falling back to local NPU OCR / SIMD icon matching (L3).
- **Model-cost aware**: Local RPC speed means little if tool outputs dump 25,000 characters into LLM context. `app_inspect` defaults to a compact Playwright-style `@eN` view (**~89% payload reduction**), supports pagination (`offset`/`limit`), `interactive_only`, and incremental `diff=True`.
- **Safe by default**: Routine workflows use **declarative restricted-DSL JSON recipes** (`recipes/*.json`) with zero arbitrary code execution, governed by a **per-app security policy** (`policy.json`: allowlist/blocklist, password-manager protection, confirmation gates, rate limiting, opt-in code compilation).
- **Honest scope**: L4 reconnaissance (`app_reverse_analyze`) surfaces hidden local ports, sockets, SQLite DBs, URL schemes, and framework hints to speed up authoring adapters or recipes — it is a reconnaissance scaffold, not magic one-click reverse engineering. For UI actions that fall back to L3 `CGEvent`, macOS still shares a single physical cursor/focus (mitigated via `restore_cursor` and `app_batch` `restore_focus`).

---

## Architecture (v3.0.0 Modular Layout)

```text
gyzh-app-bridge/
├── native/gyzh-mac-core.swift   # Persistent Swift worker: deep AX refs/composite/verify,
│                                # ScreenCaptureKit GPU capture, warm Vision NPU OCR,
│                                # Accelerate vDSP SIMD template match, CGEvent input
├── src/
│   ├── mcp_server.py            # Concurrent ThreadPoolExecutor MCP stdio router (16 tools)
│   ├── worker.py                # Persistent worker lifecycle, crash auto-recovery, rotating logs
│   ├── cdp.py                   # Zero-dependency RFC 6455 WebSocket CDP scanner & JS eval
│   ├── policy.py                # Per-app allowlist/blocklist, confirmation gates, rate limiter
│   ├── compact.py               # Compact @eN DSL formatter, pagination, incremental diff store
│   ├── recipe.py                # Declarative restricted-DSL JSON recipe engine (no eval/exec)
│   └── re_engine.py             # L4 interface reconnaissance & opt-in adapter AST validator
├── recipes/                     # Safe declarative JSON workflows (system_health, telegram_digest)
├── adapters/                    # Built-in L1/L2 hybrid adapters (clash_verge, telegram, macos_system, browser_cdp)
├── policy.example.json          # Reference security policy configuration
├── tests/
│   ├── test_unit.py             # Headless unit tests (CI-ready)
│   └── verify_v3.py             # Live 12-point macOS verification & benchmark suite
└── .github/workflows/ci.yml     # GitHub Actions macOS Swift build + Python unit tests
```

---

## Real Measured Benchmarks (Apple Silicon macOS)

| Capability | Measured Result | Notes |
| :--- | :--- | :--- |
| L1 CDP WebSocket JS Eval | **1.7 ms** | Zero-dependency stdlib RFC 6455 client |
| L1 Native macOS System (`battery`) | **9.3 ms** | Silent background execution |
| L1 Unix Socket Adapter (`clash_verge`) | **12–17 ms** | Direct mihomo socket control |
| L1/L2 Hybrid Adapter (`telegram.read_messages`) | **75.5 ms** | Background occluded chat read, shared persistent worker |
| L2 Deep AX Compact Snapshot + `@eN` Refs | **76.2 ms** | **23,969 chars → 2,650 chars (88.9% smaller)** |
| L2 Incremental Diff (`diff=True`) | **74.5 ms** | Returns only added / removed / changed elements |
| L3 Accelerate vDSP SIMD Icon Match | **81.5 ms** | Zero OpenCV, `score=1.0` pyramid NCC |
| L3 ScreenCaptureKit + Warm NPU OCR | **441.1 ms** | 62.8 ms GPU capture + 376.6 ms OCR (146 ZH+EN blocks) |
| Concurrent Non-Blocking Dispatch | **10.6 ms** | Parallel call completes while 1.2s `wait_for` runs |
| `SIGKILL` Native Worker Auto-Recovery | **116.4 ms** | Transparent worker respawn |

---

## Quick Start

### Requirements
- macOS 14+ (Apple Silicon recommended; Intel supported)
- Xcode Command Line Tools (`swiftc`) and built-in `/usr/bin/python3`
- **Zero external Python or Node packages**

### 1. Clone & Build
```bash
git clone https://github.com/Bhsrit1/gyzh-app-bridge.git
cd gyzh-app-bridge
./build.sh
```

### 2. Optional: Configure Security Policy
Copy `policy.example.json` to `policy.json` to customize:
- `mode`: `"balanced"` (default blocklist + gates) or `"strict"` (only `allowed_apps` may receive write actions)
- `blocked_apps`: defaults to blocking password managers (`Keychain Access`, `1Password`, `Bitwarden`, `KeePassXC`, `Passwords`)
- `allow_code_compile`: `false` by default (use declarative `recipes/` instead; set `true` or `GYZH_ALLOW_CODE_COMPILE=1` only when intentionally authoring Python adapters)
- `max_write_actions_per_minute`: sliding-window write rate limit (default `120`)
- `require_confirm_actions`: actions like `send_message` require explicit `confirm=True`

### 3. Grant macOS Permissions (for L2 & L3)
In **System Settings → Privacy & Security**:
- **Accessibility**: enable your MCP host app
- **Screen & System Audio Recording**: enable your MCP host app (restart host once after granting)

### 4. Register in MCP Config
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

### 5. Verify Everything
```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 tests/verify_v3.py
```

---

## 16 MCP Tools

| Category | Tools | Highlights |
| :--- | :--- | :--- |
| Discovery & State | `app_status`, `app_probe`, `app_inspect` | Frontmost tracking, compact `@eN` snapshots, pagination, incremental `diff=True` |
| Deep L2 & L3 Actions | `app_act`, `app_batch`, `app_find_image` | `ax_find` (Top-K scored candidates + subtree text), `click_ref` + post-action verification, `restore_focus`, per-step `expect` assertions, non-blocking `wait_for` |
| L1 Direct Interfaces | `app_adapter_call`, `app_cdp_probe`, `app_cdp_eval`, `app_applescript` | Shared persistent worker context, stdlib CDP WebSocket, AppleScript/JXA |
| Declarative Recipes (Recommended) | `app_list_recipes`, `app_save_recipe`, `app_run_recipe` | Restricted-DSL JSON workflows with `{{var}}` interpolation, zero arbitrary code |
| L4 Recon & Opt-In Compiler | `app_reverse_analyze`, `app_compile_adapter`, `app_register_hint` | Local port / socket / SQLite / URL scheme / stack recon; policy-gated adapter compiler |

---

## Declarative Recipe Example (`recipes/telegram_digest.json`)
```json
{
  "id": "telegram_digest",
  "app": "Telegram",
  "description": "Silent read-only Telegram status and recent messages digest.",
  "params": { "limit": { "type": "integer", "default": 5 } },
  "restore_focus": false,
  "steps": [
    { "action": "adapter", "adapter": "telegram", "adapter_action": "status" },
    { "action": "adapter", "adapter": "telegram", "adapter_action": "read_messages", "params": { "limit": "{{limit}}" } }
  ]
}
```

---

## License

MIT
