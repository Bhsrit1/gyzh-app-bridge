# Security Model & Threat Boundaries

`gyzh-app-bridge` operates locally under your macOS host app's Accessibility and Screen Recording permissions. Because desktop automation carries real risk under prompt injection, **v3.3.0** enforces fail-closed defense-in-depth by default.

## Defense-in-Depth Layers

1. **Fail-Closed Dual-Side Policy Enforcement (Python + Native Swift Worker)**
   - Policies in `policy.json` are evaluated in the MCP router AND hot-synced (on mtime change) to `gyzh-mac-core` via `policy-sync`, which checks the running target's actual `bundleIdentifier` and `localizedName`.
   - If `policy.json` is malformed or unreadable, the server enters `fail_closed` mode, denies all write operations on both Python and Swift sides, and exposes `policy_error` in `app_status`.
   - Password managers (`Keychain Access`, `1Password`, `Bitwarden`, `KeePassXC`, `Apple Passwords`) are blocked by default by both name and bundle ID.
2. **No Untargeted Global Writes & Native Coordinate Ownership Verification**
   - In `balanced` and `strict` modes, global `click_xy`, `type`, `hotkey`, `drag`, and `scroll` calls without an explicit target `app` or bound `@gNeM` ref are rejected.
   - For `click_xy` and `drag`, the native Swift worker verifies via `CGWindowListCopyWindowInfo` that the screen coordinate falls within a visible window of the target app and is not occluded by a protected app window (`COORD_OUT_OF_TARGET_WINDOW` / `OCCLUDED_BY_PROTECTED_APP`).
3. **Explicit Opt-In Script Execution & Code Compilation**
   - `allow_applescript`, `allow_cdp_eval`, and `allow_code_compile` are all **disabled by default (`false`)**. Enable them explicitly in `policy.json` only when needed.
4. **Declarative Recipes & Adapter Integrity Anchors (AND-Gated)**
   - Embedded `_sha256` in `recipes/*.json` detects accidental/external edits; the actual trust anchor is `recipe_sha256_allowlist` in `policy.json`.
   - Trusted script steps inside recipes (`applescript`, `cdp_eval`) require **both** `allow_trusted_recipe_steps: true` **and** the corresponding global switch (`allow_applescript` / `allow_cdp_eval`) — a recipe can never bypass a disabled script switch.
   - Built-in or custom L1 adapters can be pinned by file SHA-256 via `adapter_sha256_allowlist` and `enforce_adapter_allowlist: true`.
5. **Safe Retry Semantics, Cross-Process Lease & Digest-Only Audit Trail**
   - Non-idempotent native write commands (`click`, `type`, `hotkey`, `drag`, `ax-press`, etc.) are **never** retried on timeout/EOF (`code: "UNKNOWN_OUTCOME"`).
   - `InputLease` combines an in-process lock with OS-level `fcntl.flock` (`logs/input.lease.lock`) and per-step renewal so neither threads nor multiple host processes can interleave physical writes.
   - `logs/audit.jsonl` never writes plaintext for `text`, `script`, `expression`, `code`, or `prompt`; only length and 12-char SHA-256 digests are recorded.

## Recommended Production Setup
1. Copy `policy.example.json` to `policy.json`.
2. Switch `"mode": "strict"` and list only the exact `allowed_apps` / `allowed_bundle_ids` you want agents to interact with.
3. Keep `"allow_applescript": false`, `"allow_cdp_eval": false`, `"allow_code_compile": false`, and `"allow_trusted_recipe_steps": false`.
4. Pin approved recipes in `recipe_sha256_allowlist` and adapters in `adapter_sha256_allowlist`.
5. Periodically inspect `logs/audit.jsonl` via `app_audit_tail(only_denied=True)`.
