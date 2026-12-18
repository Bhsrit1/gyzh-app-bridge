# Security Model & Threat Boundaries

`gyzh-app-bridge` operates locally under your macOS host app's Accessibility and Screen Recording permissions. Because desktop automation carries real risk under prompt injection, v3.2.0 enforces defense-in-depth by default.

## Defense-in-Depth Layers

1. **Dual-Side Policy Enforcement (Python + Native Swift Worker)**
   - Policies in `policy.json` are evaluated in the MCP router AND synchronized directly to `gyzh-mac-core` via `policy-sync`, which checks the running target's actual `bundleIdentifier` and `localizedName` before executing UI commands.
   - Password managers (`Keychain Access`, `1Password`, `Bitwarden`, `KeePassXC`, `Apple Passwords`) are blocked by default by both name and bundle ID.
2. **No Untargeted Global Writes**
   - In `balanced` and `strict` modes, global `click_xy`, `type`, `hotkey`, `drag`, and `scroll` calls without an explicit target `app` or bound `@gNeM` ref are rejected.
3. **Restricted Declarative Recipes with SHA-256 Integrity**
   - Routine automation should be authored as JSON recipes (`recipes/*.json`) rather than arbitrary Python adapters.
   - By default, recipes reject `applescript`, `cdp_eval`, and write `adapter` calls (`allow_trusted_recipe_steps: false`).
   - Saving a recipe requires `confirm=True` and embeds a canonical `_sha256` digest verified on every execution to prevent silent tampering.
4. **Script Body Scanning & Opt-In Code Compilation**
   - `app_applescript` scans script text for references to blocked sensitive apps.
   - `app_compile_adapter` is disabled by default (`allow_code_compile: false`). Enable it only intentionally via `policy.json` or `GYZH_ALLOW_CODE_COMPILE=1`.
5. **Confirmation Gates, Per-Step Rate Limiting & Circuit Breaker**
   - Sensitive actions (`send_message`, `delete`, `purchase`, `password`, `shutdown`) require explicit `confirm=True`.
   - Write rate limits are enforced per individual step (including steps inside `app_batch`) both globally and per app.
   - Repeated consecutive failures against an app automatically trip a 30-second per-app circuit breaker.
6. **Concurrency Lease & Full JSONL Audit Trail**
   - `InputLease` serializes all write sequences globally so concurrent agent calls cannot interleave keystrokes, clicks, or focus.
   - Every allow/deny/error decision is written to `logs/audit.jsonl` with automatic redaction of common secret keys/tokens and can be inspected via `app_audit_tail`.

## Recommended Production Setup
1. Copy `policy.example.json` to `policy.json`.
2. Switch `"mode": "strict"` and list only the exact `allowed_apps` / `allowed_bundle_ids` you want agents to interact with.
3. Keep `"allow_code_compile": false` and `"allow_trusted_recipe_steps": false`.
4. Periodically review `logs/audit.jsonl` or call `app_audit_tail(only_denied=True)`.
