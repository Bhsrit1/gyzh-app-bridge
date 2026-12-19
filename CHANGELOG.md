# Changelog

All notable changes to `gyzh-app-bridge` are documented in this file.

## [3.3.1] - 2026-12-19

### Security & Native Core Hardening
- **Strict Z-order occlusion check & drag endpoint verification**: `verifyPointInAppWindow` in `native/src/Common.swift` now rejects clicks/drags whenever the topmost visible window covering `(x, y)` is not the target app (`OCCLUDED_BY_PROTECTED_APP` or `OCCLUDED_BY_OTHER_WINDOW`), and `drag` validates both start `(x1, y1)` and end `(x2, y2)` coordinates.
- **On-screen window selection fix**: `native/src/Capture.swift` now prioritizes `isOnScreen == true` windows and exact title matches over off-screen helper windows (e.g., WeChat 4.x hidden helper window).
- **Pre-pinned built-in adapter hashes**: `policy.example.json` ships with `enforce_adapter_allowlist: true` and verified SHA-256 hashes for all 6 built-in adapters (`browser_cdp`, `clash_verge`, `macos_system`, `telegram`, `wechat`, `workbuddy`), guarded by regression test `test_33`.

### Features & Adapters
- **Latency-aware interface router (`src/router.py`)**: `app_probe` ranks discovered channels by `effective_cost_ms = measured_or_ewma_ms + foreground_penalty + failure_penalty` (~9.4 us pure routing) and persists live EWMA stats to `logs/channel_stats.json`.
- **Zero-screenshot L1 WorkBuddy adapter (`adapters/workbuddy.py`)**: Direct SQLite/JSONL reads (<15 ms) + background Electron CDP IPC (`window.__wbInvoke`).
- **Pure-background Telegram send (`adapters/telegram.py`)**: Uses `AXSetValue` + `AXPress` on the `Send` button with zero focus hijack.
- **Safe WeChat 4.x adapter (`adapters/wechat.py`)**: Zero-injection Cmd+F + on-screen NPU OCR chat-header guard + focus restore.

### Tests
- Expanded headless test suite to **33 zero-warning unit tests** (`tests/test_unit.py`).

## [3.3.0] - 2026-12-19

### Breaking Changes
- **Script execution disabled by default**: `allow_applescript` and `allow_cdp_eval` now default to `false` in `policy.json`. Explicit opt-in is required to execute AppleScript/JXA or CDP JavaScript.
- **Removed fragile text-blocklist script scanner**: Replaced `check_script_body` substring matching with explicit policy switches (`allow_applescript` / `allow_cdp_eval`) and confirmation gates.
- **Coordinate ownership verification on `click_xy` / `drag`**: When `app` is provided, the native Swift worker now verifies via `CGWindowListCopyWindowInfo` that the target coordinate falls within a visible window of that app and is not occluded by a protected/blocked app window (`COORD_OUT_OF_TARGET_WINDOW` / `OCCLUDED_BY_PROTECTED_APP`).

### Security & Reliability Hardening
- **Fail-closed policy loader**: Malformed or unreadable `policy.json` no longer falls back to `balanced`; it enters `fail_closed` mode, denies all write operations, syncs `failClosed: true` to the native worker, and surfaces `policy_error` in `app_status`.
- **Policy hot-sync**: `mcp_server.py` tracks `policy.json` mtime and automatically re-syncs updated policies to the persistent Swift worker.
- **Recipe trust anchor + AND gate**: Clarified embedded `_sha256` as an accidental-edit checksum; added `recipe_sha256_allowlist` trust anchor in `policy.json`. Trusted script steps inside recipes (`applescript`, `cdp_eval`) require **both** `allow_trusted_recipe_steps: true` **and** the corresponding global switch (`allow_applescript` / `allow_cdp_eval`).
- **Adapter integrity allowlist**: Added `adapter_sha256_allowlist` and `enforce_adapter_allowlist` in `policy.json` to verify L1 adapter file SHA-256 hashes before execution.
- **Audit payload digesting**: `logs/audit.jsonl` no longer records plaintext for `text`, `script`, `expression`, `code`, or `prompt`; only character length and 12-char SHA-256 digest are stored.
- **Safe worker retry semantics**: Non-idempotent write commands (`click`, `type`, `hotkey`, `drag`, `scroll`, `ax-press`, `ax-act-ref`, `ax-set-value`, `ax-menu`, `focus`) are never retried on timeout/EOF; they restart the worker and return `code: "UNKNOWN_OUTCOME"`.
- **Generation-isolated worker queues**: `CoreWorker._pending` is keyed by `(generation, rid)` so an old worker's EOF never clears or wakes waiters of a newly spawned worker.
- **Cross-process renewable `InputLease`**: Upgraded `InputLeaseManager` with `fcntl.flock` OS file locking (`logs/input.lease.lock`) and per-step `renew(lease_id)` during `app_batch` execution.

### Tests
- Expanded headless security & concurrency regression suite from 22 to **30 unit tests** (`tests/test_unit.py`).

## [3.2.0] - 2026-12-19
- Initial public hardened release with 6-module Swift core, queue-driven worker, in-process `InputLease`, BundleID policy sync, compact `@gNeM` AX views, SHA-256 declarative recipes, and MCP `2025-06-18` protocol support.
