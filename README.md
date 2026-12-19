# gyzh-app-bridge

**A zero-dependency, low-latency, auditable local macOS automation MCP server for AI agents.**

Built with a modular Apple Silicon native Swift worker (`AXUIElement` + `ScreenCaptureKit` + Apple Vision NPU OCR + `Accelerate` vDSP template matching + `CGEvent`) and a concurrent pure-Python stdlib MCP server.

### Core Principles
1. **Least-privilege & auditable by default**: Defense-in-depth per-app policy enforced in both Python and the native Swift worker (by real PID & Bundle ID), untargeted global writes blocked, password managers protected, SHA-256 verified declarative recipes, and full `logs/audit.jsonl` replay.
2. **AX semantics as a first-class citizen**: Monotonic epoch handles (`@g1e1`, never reused) with `STALE_REF` detection, subtree text aggregation (`compositeText`), `AXIdentifier` + reusable locators, `allow_ambiguous=False` disambiguation, menu bar traversal (`ax_menu`), and post-action verification.
3. **Model-cost aware**: `app_inspect` defaults to a compact `@gNeM [Role] "Label" (cx,cy)` format (**~89% payload reduction**), with pagination, `interactive_only`, and session-isolated incremental `diff=True`.
4. **Concurrency-safe**: Queue-driven worker reader threads (no `select()` + `TextIOWrapper` buffering bug), global `InputLease` serializing write sequences while read calls run in parallel, and ~120–200 ms crash auto-recovery.
5. **Honest boundaries**: L4 reconnaissance (`app_reverse_analyze`) is a passive discovery scaffold for ports/sockets/SQLite/URL schemes, not magic one-click reverse engineering. L3 `CGEvent` actions still share macOS's single physical cursor/focus (mitigated via default `restore_cursor=True`, full multi-type pasteboard restore, and `app_batch` `restore_focus=True`).

---

## Modular Architecture (v3.3.1)

```text
gyzh-app-bridge/
├── native/src/
│   ├── Common.swift             # Worker-side BundleID policy enforcement, displays & window lookup
│   ├── Capture.swift            # ScreenCaptureKit GPU zero-copy capture + screencapture fallback
│   ├── VisionMatch.swift        # Warm Apple Vision NPU OCR + Accelerate vDSP pyramid NCC matcher
│   ├── AX.swift                 # Monotonic epoch @gNeM refs, STALE_REF, compositeText, locators, ax_menu
│   ├── Input.swift              # CGEvent click/drag/scroll/hotkey + full multi-type NSPasteboard restore
│   └── main.swift               # NDJSON persistent serve loop & CLI entrypoint
├── src/
│   ├── mcp_server.py            # Concurrent MCP server (v2025-06-18 negotiation, ping, cancel, isError, 17 tools)
│   ├── worker.py                # Dedicated stdout/stderr reader threads + Queue + p50/p95 + stderr ring buffer
│   ├── lease.py                 # Global exclusive InputLease for write sequences
│   ├── policy.py                # Per-app BundleID policy, script scanner, per-step rate limiter, circuit breaker
│   ├── audit.py                 # Redacting rotating logs/audit.jsonl + app_audit_tail
│   ├── compact.py               # Compact @gNeM DSL view (~89% smaller), pagination, session-isolated diff
│   ├── recipe.py                # Restricted-DSL JSON recipes with SHA-256 tamper verification
│   ├── cdp.py                   # Zero-dependency RFC 6455 WebSocket CDP scanner & JS evaluator
│   └── re_engine.py             # L4 passive interface reconnaissance & opt-in adapter AST validator
├── recipes/                     # SHA-256 signed declarative workflows (system_health, telegram_digest)
├── adapters/                    # mtime-cached L1/L2 hybrid adapters (clash_verge, telegram, macos_system, browser_cdp)
├── policy.example.json          # Reference security policy
├── SECURITY.md                  # Threat model & hardening guide
├── tests/
│   ├── test_unit.py             # 22 headless unit & security regression tests (CI-ready)
│   └── verify_v3.py             # 14-point live macOS verification & benchmark suite
└── .github/workflows/ci.yml     # GitHub Actions macOS Swift build + Python unit/security CI
```

---

## Real Measured Benchmarks (Apple Silicon macOS)

| Capability | Measured Result | Notes |
| :--- | :--- | :--- |
| MCP `ping` | **3.7 ms** | Negotiates `2025-06-18` / `2025-03-26` / `2024-11-05` |
| L1 CDP WebSocket JS Eval | **1.7–3.1 ms** | Zero-dependency stdlib RFC 6455 client |
| L1 Native macOS System (`battery`) | **9–20 ms** | Silent background execution |
| L1 Unix Socket Adapter (`clash_verge`) | **12–17 ms** | Direct mihomo socket control |
| L1/L2 Hybrid Adapter (`telegram.read_messages`) | **75.5 ms** | Background occluded chat read, shared worker |
| L2 Compact AX Snapshot (`@gNeM` refs) | **25,925 → 2,765 chars** | **89.3% context reduction** |
| L2 Incremental Diff (`diff=True`) | **0 diff on idle** | Session-isolated baseline comparison |
| L3 Accelerate vDSP SIMD Icon Match | **80–150 ms** | Zero OpenCV, `score=1.0` |
| L3 ScreenCaptureKit + Warm NPU OCR | **~440–800 ms** | GPU zero-copy capture + accurate ZH/EN Vision |
| Concurrent Non-Blocking Read during `wait_for` | **10–20 ms** | Parallel read runs while 1s `wait_for` polls |
| `SIGKILL` Native Worker Auto-Recovery | **116–197 ms** | Transparent automatic worker respawn |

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

### 2. Configure Security Policy (Recommended)
```bash
cp policy.example.json policy.json
# Edit policy.json: set "mode": "strict" and restrict allowed_apps / allowed_bundle_ids
```
See [SECURITY.md](./SECURITY.md) for the full threat model and hardening controls.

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

### 5. Run Test Suites
```bash
# Headless unit & 14 security/concurrency regression tests
python3 -m unittest discover -s tests -p "test_*.py" -v

# Live 14-point macOS end-to-end verification
python3 tests/verify_v3.py
```

---

## 17 MCP Tools

| Category | Tools |
| :--- | :--- |
| Discovery, Diagnostics & Audit | `app_status`, `app_probe`, `app_inspect`, `app_audit_tail` |
| Deep L2 Semantic & L3 Input | `app_act` (`ax_find`, `click_ref`, `ax_menu`, `click_text`, `ax_set_value`, `click_xy`, `click_image`, `type`, `hotkey`, `scroll`, `drag`, `focus`, `wait_for`), `app_batch`, `app_find_image` |
| L1 Direct Interfaces | `app_adapter_call`, `app_cdp_probe`, `app_cdp_eval`, `app_applescript` |
| SHA-256 Declarative Recipes | `app_list_recipes`, `app_save_recipe`, `app_run_recipe` |
| L4 Recon & Opt-In Compiler | `app_reverse_analyze`, `app_compile_adapter`, `app_register_hint` |

---

## License

MIT
