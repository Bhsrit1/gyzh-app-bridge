"""
Hardened Declarative Restricted-DSL Recipe Engine (v3.3.0).
Integrity & trust model:
  - Embedded `_sha256` detects accidental/external edits to recipe JSON files.
  - Trust anchor lives in `policy.json` (`recipe_sha256_allowlist`): when non-empty,
    only recipes whose computed SHA-256 appears in the allowlist may run.
  - Trusted script steps (`applescript`, `cdp_eval`) require BOTH `allow_trusted_recipe_steps`
    AND the corresponding global script switch (`allow_applescript` / `allow_cdp_eval`) — AND logic,
    so a recipe can never bypass a disabled script switch.
"""
import hashlib
import json
import os
import re
import time

SAFE_STEP_ACTIONS = {
    "focus",
    "ax_find",
    "click_ref",
    "click_text",
    "ax_set_value",
    "ax_menu",
    "scroll",
    "wait_for",
    "sleep_ms",
    "inspect",
}

TRUSTED_STEP_ACTIONS = {"adapter", "applescript", "cdp_eval"}
ALL_RECIPE_ACTIONS = SAFE_STEP_ACTIONS | TRUSTED_STEP_ACTIONS
VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _interpolate(obj, variables: dict):
    if isinstance(obj, str):
        m = re.fullmatch(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}", obj)
        if m and m.group(1) in variables:
            return variables[m.group(1)]
        return VAR_RE.sub(lambda mm: str(variables.get(mm.group(1), mm.group(0))), obj)
    if isinstance(obj, list):
        return [_interpolate(x, variables) for x in obj]
    if isinstance(obj, dict):
        return {k: _interpolate(v, variables) for k, v in obj.items()}
    return obj


def compute_recipe_hash(recipe: dict) -> str:
    canonical = {k: v for k, v in recipe.items() if k != "_sha256"}
    blob = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def validate_recipe(recipe: dict, policy_cfg: dict = None, is_readonly_adapter_fn=None) -> tuple:
    if not isinstance(recipe, dict):
        return False, "Recipe must be a JSON object"
    rid = recipe.get("id", "")
    if not re.match(r"^[a-z][a-z0-9_-]{1,48}$", str(rid)):
        return False, "Recipe 'id' must match ^[a-z][a-z0-9_-]{1,48}$"
    steps = recipe.get("steps")
    if not isinstance(steps, list) or not steps:
        return False, "Recipe must contain a non-empty 'steps' array"

    pol = policy_cfg or {}
    allow_trusted = bool(pol.get("allow_trusted_recipe_steps", False))
    allow_ro_adapter = bool(pol.get("allow_readonly_recipe_adapters", True))
    allow_as = bool(pol.get("allow_applescript", False))
    allow_cdp = bool(pol.get("allow_cdp_eval", False))

    for idx, st in enumerate(steps):
        if not isinstance(st, dict):
            return False, f"Step {idx} must be an object"
        act = st.get("action")
        if act in SAFE_STEP_ACTIONS:
            continue
        if act == "adapter":
            ad_act = st.get("adapter_action") or st.get("method", "")
            is_ro = callable(is_readonly_adapter_fn) and is_readonly_adapter_fn(ad_act)
            if allow_trusted or (allow_ro_adapter and is_ro):
                continue
            return False, f"Step {idx} uses write/untrusted adapter action '{ad_act}' disallowed in recipes by policy"
        if act == "applescript":
            if allow_trusted and allow_as:
                continue
            return (
                False,
                f"Step {idx} uses 'applescript' which requires BOTH allow_trusted_recipe_steps=true "
                "AND allow_applescript=true in policy.json",
            )
        if act == "cdp_eval":
            if allow_trusted and allow_cdp:
                continue
            return (
                False,
                f"Step {idx} uses 'cdp_eval' which requires BOTH allow_trusted_recipe_steps=true "
                "AND allow_cdp_eval=true in policy.json",
            )
        return False, f"Step {idx} uses disallowed action '{act}'. Safe actions: {sorted(SAFE_STEP_ACTIONS)}"
    return True, None


def list_recipes(recipes_dir: str) -> list:
    if not os.path.isdir(recipes_dir):
        return []
    out = []
    for fn in sorted(os.listdir(recipes_dir)):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(recipes_dir, fn)
        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = json.load(f)
            stored = data.get("_sha256")
            actual = compute_recipe_hash(data)
            out.append({
                "id": data.get("id", fn[:-5]),
                "app": data.get("app", ""),
                "description": data.get("description", ""),
                "params_schema": data.get("params", {}),
                "steps_count": len(data.get("steps") or []),
                "sha256": actual,
                "sha256_valid": (stored == actual) if stored else False,
                "file": fp,
            })
        except Exception as e:
            out.append({"id": fn[:-5], "error": str(e), "file": fp})
    return out


def save_recipe(recipes_dir: str, recipe: dict, overwrite: bool = False, policy_cfg: dict = None, is_readonly_adapter_fn=None) -> dict:
    ok, err = validate_recipe(recipe, policy_cfg=policy_cfg, is_readonly_adapter_fn=is_readonly_adapter_fn)
    if not ok:
        return {"ok": False, "error": err}
    os.makedirs(recipes_dir, exist_ok=True)
    rid = recipe["id"]
    path = os.path.join(recipes_dir, f"{rid}.json")
    if os.path.exists(path) and not overwrite:
        return {"ok": False, "error": f"Recipe '{rid}' already exists; pass overwrite=True to update."}
    to_save = dict(recipe)
    to_save["_sha256"] = compute_recipe_hash(to_save)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(to_save, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    return {"ok": True, "id": rid, "path": path, "sha256": to_save["_sha256"], "steps_count": len(recipe["steps"])}


def load_recipe(recipes_dir: str, recipe_id: str, policy_cfg: dict = None, is_readonly_adapter_fn=None) -> tuple:
    if not re.match(r"^[a-z][a-z0-9_-]{1,48}$", str(recipe_id or "")):
        return None, f"Invalid recipe_id: {recipe_id}"
    path = os.path.join(recipes_dir, f"{recipe_id}.json")
    if not os.path.isfile(path):
        return None, f"Recipe not found: {recipe_id}"
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    stored = data.get("_sha256")
    actual = compute_recipe_hash(data)
    if not stored or stored != actual:
        return None, f"Checksum mismatch for recipe '{recipe_id}': SHA-256 mismatch (file modified outside app_save_recipe)"

    pol = policy_cfg or {}
    allowlist = [str(h).strip().lower() for h in (pol.get("recipe_sha256_allowlist") or []) if str(h).strip()]
    if allowlist and actual.lower() not in allowlist:
        return (
            None,
            f"Recipe '{recipe_id}' (sha256 {actual[:12]}...) is not in policy.json recipe_sha256_allowlist",
        )

    ok, err = validate_recipe(data, policy_cfg=pol, is_readonly_adapter_fn=is_readonly_adapter_fn)
    if not ok:
        return None, f"Recipe rejected by policy: {err}"
    return data, None


def run_recipe(recipes_dir: str, recipe_id: str, params: dict, batch_executor, policy_cfg: dict = None, is_readonly_adapter_fn=None) -> dict:
    t0 = time.time()
    recipe, err = load_recipe(recipes_dir, recipe_id, policy_cfg=policy_cfg, is_readonly_adapter_fn=is_readonly_adapter_fn)
    if err:
        return {"ok": False, "error": err}

    defaults = {}
    for k, spec in (recipe.get("params") or {}).items():
        if isinstance(spec, dict) and "default" in spec:
            defaults[k] = spec["default"]
        elif not isinstance(spec, dict):
            defaults[k] = spec
    merged = {**defaults, **(params or {})}

    steps = _interpolate(recipe["steps"], merged)
    res = batch_executor({
        "app": recipe.get("app"),
        "restore_focus": bool(recipe.get("restore_focus", False)),
        "stop_on_error": bool(recipe.get("stop_on_error", True)),
        "on_error": recipe.get("on_error", "stop"),
        "rollback_steps": _interpolate(recipe.get("rollback_steps") or [], merged),
        "steps": steps,
    })
    res["recipe_id"] = recipe_id
    res["recipe_sha256"] = recipe.get("_sha256")
    res["recipe_elapsed_ms"] = round((time.time() - t0) * 1000, 1)
    return res
