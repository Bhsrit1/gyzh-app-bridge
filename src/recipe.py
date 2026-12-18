"""
Declarative Restricted-DSL Recipe Engine (Zero Arbitrary Code Execution).
Replaces arbitrary Python code generation for standard desktop workflows with
auditable, parameterizable JSON recipes stored in `recipes/*.json`.
"""
import json
import os
import re
import time

ALLOWED_STEP_ACTIONS = {
    "adapter",
    "focus",
    "ax_find",
    "click_ref",
    "click_text",
    "click_xy",
    "click_image",
    "ax_set_value",
    "type",
    "hotkey",
    "scroll",
    "drag",
    "wait_for",
    "sleep_ms",
    "cdp_eval",
    "applescript",
    "inspect",
}

VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _interpolate(obj, variables: dict):
    if isinstance(obj, str):
        # Exact full-string substitution preserves non-string types (bool/int/list)
        m = re.fullmatch(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}", obj)
        if m and m.group(1) in variables:
            return variables[m.group(1)]
        return VAR_RE.sub(lambda mm: str(variables.get(mm.group(1), mm.group(0))), obj)
    if isinstance(obj, list):
        return [_interpolate(x, variables) for x in obj]
    if isinstance(obj, dict):
        return {k: _interpolate(v, variables) for k, v in obj.items()}
    return obj


def validate_recipe(recipe: dict) -> tuple:
    if not isinstance(recipe, dict):
        return False, "Recipe must be a JSON object"
    rid = recipe.get("id", "")
    if not re.match(r"^[a-z][a-z0-9_-]{1,48}$", str(rid)):
        return False, "Recipe 'id' must match ^[a-z][a-z0-9_-]{1,48}$"
    steps = recipe.get("steps")
    if not isinstance(steps, list) or not steps:
        return False, "Recipe must contain a non-empty 'steps' array"
    for idx, st in enumerate(steps):
        if not isinstance(st, dict):
            return False, f"Step {idx} must be an object"
        act = st.get("action")
        if act not in ALLOWED_STEP_ACTIONS:
            return False, f"Step {idx} uses disallowed action '{act}'. Allowed: {sorted(ALLOWED_STEP_ACTIONS)}"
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
            out.append({
                "id": data.get("id", fn[:-5]),
                "app": data.get("app", ""),
                "description": data.get("description", ""),
                "params_schema": data.get("params", {}),
                "steps_count": len(data.get("steps") or []),
                "file": fp,
            })
        except Exception as e:
            out.append({"id": fn[:-5], "error": str(e), "file": fp})
    return out


def save_recipe(recipes_dir: str, recipe: dict, overwrite: bool = False) -> dict:
    ok, err = validate_recipe(recipe)
    if not ok:
        return {"ok": False, "error": err}
    os.makedirs(recipes_dir, exist_ok=True)
    rid = recipe["id"]
    path = os.path.join(recipes_dir, f"{rid}.json")
    if os.path.exists(path) and not overwrite:
        return {"ok": False, "error": f"Recipe '{rid}' already exists; pass overwrite=True to update."}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(recipe, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    return {"ok": True, "id": rid, "path": path, "steps_count": len(recipe["steps"])}


def load_recipe(recipes_dir: str, recipe_id: str) -> tuple:
    if not re.match(r"^[a-z][a-z0-9_-]{1,48}$", str(recipe_id or "")):
        return None, f"Invalid recipe_id: {recipe_id}"
    path = os.path.join(recipes_dir, f"{recipe_id}.json")
    if not os.path.isfile(path):
        return None, f"Recipe not found: {recipe_id}"
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    ok, err = validate_recipe(data)
    if not ok:
        return None, f"Invalid recipe file: {err}"
    return data, None


def run_recipe(recipes_dir: str, recipe_id: str, params: dict, batch_executor) -> dict:
    t0 = time.time()
    recipe, err = load_recipe(recipes_dir, recipe_id)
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
        "steps": steps,
    })
    res["recipe_id"] = recipe_id
    res["recipe_elapsed_ms"] = round((time.time() - t0) * 1000, 1)
    return res
