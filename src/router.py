"""
Latency-Aware Interface Selection & Adaptive Router (v3.4-preview / router.py).
When onboarding or calling any macOS app, ranks every discovered interface channel by:
  effective_cost_ms = measured_ms + foreground_penalty_ms + failure_penalty_ms
Persists live EWMA latency & success metrics to `logs/channel_stats.json` so both
initial onboarding (`app_probe`) and repeated calls automatically pick the lowest-latency,
lowest-interference interface available.
"""
import json
import os
import threading
import time

# Default prior latency estimates (ms) before live measurements are recorded
DEFAULT_CHANNEL_PRIORS = {
    "L1_LOCAL_SOCKET_OR_HTTP": {"prior_ms": 8.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_LOCAL_DB_OR_JSONL": {"prior_ms": 12.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_CDP_IPC": {"prior_ms": 15.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_ADAPTER": {"prior_ms": 18.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_PROTOCOL_API": {"prior_ms": 60.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_APPLESCRIPT": {"prior_ms": 55.0, "background": True, "foreground_penalty_ms": 0.0},
    "L1_CDP_CANDIDATE": {"prior_ms": 20.0, "background": True, "foreground_penalty_ms": 100.0},
    "L2_AX_SEMANTIC": {"prior_ms": 180.0, "background": True, "foreground_penalty_ms": 50.0},
    "L3_NPU_OCR_AND_TEMPLATE": {"prior_ms": 500.0, "background": False, "foreground_penalty_ms": 2000.0},
    "L4_NEED_RE": {"prior_ms": 9999.0, "background": False, "foreground_penalty_ms": 5000.0},
}


class InterfaceRouter:
    def __init__(self, stats_path: str = None, ewma_alpha: float = 0.35):
        self.stats_path = stats_path
        self.ewma_alpha = ewma_alpha
        self._lock = threading.Lock()
        self._stats = {}  # app_key -> {channel -> {ewma_ms, samples, ok_count, fail_count, last_ms, last_ts}}
        self._load()

    def _app_key(self, app: str) -> str:
        return (app or "_global").strip().lower()

    def _load(self):
        if not self.stats_path or not os.path.isfile(self.stats_path):
            return
        try:
            with open(self.stats_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self._stats = data
        except Exception:
            self._stats = {}

    def _save_locked(self):
        if not self.stats_path:
            return
        try:
            parent = os.path.dirname(self.stats_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = self.stats_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._stats, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.stats_path)
        except Exception:
            pass

    def record(self, app: str, channel: str, elapsed_ms: float, ok: bool, foreground_required: bool = False):
        if not channel:
            return
        akey = self._app_key(app)
        ms = max(0.1, float(elapsed_ms))
        with self._lock:
            app_map = self._stats.setdefault(akey, {})
            rec = app_map.get(channel)
            if not rec:
                rec = {
                    "ewma_ms": round(ms, 1),
                    "samples": 0,
                    "ok_count": 0,
                    "fail_count": 0,
                    "consecutive_failures": 0,
                    "foreground_required": bool(foreground_required),
                }
                app_map[channel] = rec
            else:
                rec["ewma_ms"] = round((1.0 - self.ewma_alpha) * rec["ewma_ms"] + self.ewma_alpha * ms, 1)
                if foreground_required:
                    rec["foreground_required"] = True

            rec["samples"] += 1
            rec["last_ms"] = round(ms, 1)
            rec["last_ts"] = round(time.time(), 1)
            if ok:
                rec["ok_count"] += 1
                rec["consecutive_failures"] = 0
            else:
                rec["fail_count"] += 1
                rec["consecutive_failures"] = rec.get("consecutive_failures", 0) + 1
            self._save_locked()

    def get_app_stats(self, app: str) -> dict:
        akey = self._app_key(app)
        with self._lock:
            return json.loads(json.dumps(self._stats.get(akey, {})))

    def score_channel(self, app: str, channel: str, measured_ms: float = None, background: bool = None) -> dict:
        prior = DEFAULT_CHANNEL_PRIORS.get(channel, {"prior_ms": 300.0, "background": True, "foreground_penalty_ms": 200.0})
        akey = self._app_key(app)
        with self._lock:
            hist = dict(self._stats.get(akey, {}).get(channel, {}))

        if measured_ms is not None and measured_ms > 0:
            est_ms = float(measured_ms)
            source = "live_probe"
        elif hist.get("samples", 0) > 0:
            est_ms = float(hist["ewma_ms"])
            source = "ewma_history"
        else:
            est_ms = float(prior["prior_ms"])
            source = "prior_estimate"

        is_bg = prior["background"] if background is None else bool(background)
        if hist.get("foreground_required"):
            is_bg = False

        fg_penalty = 0.0 if is_bg else max(prior["foreground_penalty_ms"], 1500.0)
        # Apply gentle penalty for unexposed candidates that need a one-time setup (e.g. CDP flag)
        if channel == "L1_CDP_CANDIDATE":
            fg_penalty = max(fg_penalty, prior["foreground_penalty_ms"])

        samples = int(hist.get("samples", 0))
        fails = int(hist.get("fail_count", 0))
        consec_fails = int(hist.get("consecutive_failures", 0))
        success_rate = round((samples - fails) / samples, 3) if samples > 0 else 1.0
        fail_penalty = consec_fails * 600.0 + (1.0 - success_rate) * 1000.0

        effective_cost = round(est_ms + fg_penalty + fail_penalty, 1)
        return {
            "channel": channel,
            "est_ms": round(est_ms, 1),
            "source": source,
            "background": is_bg,
            "success_rate": success_rate,
            "samples": samples,
            "effective_cost_ms": effective_cost,
        }

    def rank_channels(self, app: str, candidates: list) -> list:
        """
        candidates: list of dicts, each with at least {"layer": str} and optional
        {"measured_ms": float, "background": bool, ...}.
        Returns candidates sorted from lowest effective_cost_ms (fastest + silent + reliable) to highest.
        """
        ranked = []
        for c in candidates:
            layer = c.get("layer") or c.get("channel") or "UNKNOWN"
            sc = self.score_channel(
                app,
                layer,
                measured_ms=c.get("measured_ms"),
                background=c.get("background"),
            )
            merged = dict(c)
            merged["routing"] = sc
            ranked.append(merged)
        ranked.sort(key=lambda item: item["routing"]["effective_cost_ms"])
        return ranked
