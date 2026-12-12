"""
ArchRecon Dynamic Priority & Decay Engine (Mathematical Foundation)
Implements the 60/40 weighted formula, Shannon entropy weighting, and geometric decay.
"""

from typing import Tuple, Dict, Any
from ai.schemas import SignalMetrics, AllocationStrategy


# Weights defined in the 2026 Updated Blueprint
WEIGHT_JS_ENTROPY = 0.35
WEIGHT_API_SURFACE = 0.35
WEIGHT_EXPOSURE = 0.15
WEIGHT_TECH_COMPLEXITY = 0.15

WEIGHT_SIGNAL = 0.60
WEIGHT_ROI = 0.40

DEFAULT_DECAY_DELTA = 0.15  # 15% decay per iteration
MAX_RECURSION_DEPTH = 3      # Prevent infinite loops


def compute_signal_score(metrics: SignalMetrics) -> float:
    """
    Computes Signal Score (1.0 - 10.0) from the 4 signal-to-noise pillars:
    Signal = (JS_Entropy * 0.35) + (API_Surface * 0.35) + (Exposure * 0.15) + (Tech_Complexity * 0.15)
    """
    raw_signal = (
        (metrics.js_entropy * WEIGHT_JS_ENTROPY) +
        (metrics.api_surface * WEIGHT_API_SURFACE) +
        (metrics.exposure * WEIGHT_EXPOSURE) +
        (metrics.tech_complexity * WEIGHT_TECH_COMPLEXITY)
    )
    return round(max(1.0, min(10.0, raw_signal)), 3)


def compute_roi_score(exposure: float, historical_likelihood: float) -> float:
    """
    Computes ROI Score (1.0 - 10.0):
    ROI = Asset Exposure (1-10) * Historical Bug Likelihood (0.0 - 1.0)
    """
    raw_roi = exposure * max(0.0, min(1.0, historical_likelihood))
    return round(max(1.0, min(10.0, raw_roi)), 3)


def compute_final_priority(signal_score: float, roi_score: float) -> float:
    """
    Computes Final Priority Score (1.0 - 10.0):
    Final Priority = (Signal Score * 0.6) + (ROI Score * 0.4)
    """
    final = (signal_score * WEIGHT_SIGNAL) + (roi_score * WEIGHT_ROI)
    return round(max(1.0, min(10.0, final)), 3)


def apply_geometric_decay(
    base_priority: float,
    iteration: int,
    delta: float = DEFAULT_DECAY_DELTA
) -> float:
    """
    Applies geometric decay to prevent infinite rabbit holes:
    S_n = S_0 * (1 - delta)^n
    """
    if iteration <= 0:
        return base_priority
    decay_factor = (1.0 - delta) ** iteration
    decayed = base_priority * decay_factor
    return round(max(0.0, min(10.0, decayed)), 3)


def determine_strategy(priority_score: float) -> AllocationStrategy:
    """
    80/20 Exploitation vs. Exploration balance rule:
    - >= 7.0: EXPLOITATION (Deep recursive active probes: Katana, x8, ffuf)
    - 4.0 - 6.9: EXPLORATION (Lightweight surface probing)
    - < 4.0: DISCARD (Deprioritized)
    """
    if priority_score >= 7.0:
        return AllocationStrategy.EXPLOITATION
    elif priority_score >= 4.0:
        return AllocationStrategy.EXPLORATION
    return AllocationStrategy.DISCARD


def evaluate_target_priority(
    metrics: SignalMetrics,
    historical_likelihood: float,
    iteration: int = 0,
    delta: float = DEFAULT_DECAY_DELTA
) -> Dict[str, Any]:
    """
    Complete priority evaluation workflow:
    Calculates Signal, ROI, Final Priority, Applies Decay, and decides Allocation Strategy.
    """
    signal = compute_signal_score(metrics)
    roi = compute_roi_score(metrics.exposure, historical_likelihood)
    base_priority = compute_final_priority(signal, roi)
    decayed_priority = apply_geometric_decay(base_priority, iteration, delta)
    strategy = determine_strategy(decayed_priority)
    
    should_recurse = (
        decayed_priority >= 7.0 and 
        iteration < MAX_RECURSION_DEPTH and 
        strategy == AllocationStrategy.EXPLOITATION
    )

    return {
        "signal_score": signal,
        "roi_score": roi,
        "base_priority": base_priority,
        "decayed_priority": decayed_priority,
        "iteration": iteration,
        "strategy": strategy.value,
        "should_recurse": should_recurse
    }
