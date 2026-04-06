from __future__ import annotations

from dataclasses import dataclass


@dataclass
class PowerTrace:
    """Power consumption trace data."""

    samples: list[float]
    metadata: dict


def simple_power_analysis(trace: PowerTrace, threshold: float | None = None) -> dict:
    """Simple Power Analysis (SPA) on power trace.

    SPA can directly reveal the scalar in scalar multiplication if
    the implementation uses variable-time algorithms.

    Args:
        trace: Power trace data.
        threshold: Detection threshold.

    Returns:
        SPA analysis results.

    Example:
        >>> result = simple_power_analysis(power_trace)
    """
    samples = trace.samples

    if not samples:
        return {"error": "Empty trace"}

    if threshold is None:
        threshold = sum(samples) / len(samples)

    high_count = sum(1 for s in samples if s > threshold)
    ratio = high_count / len(samples)

    is_pattern_daa = 0.3 < ratio < 0.7

    return {
        "trace_length": len(samples),
        "high_samples": high_count,
        "ratio": ratio,
        "pattern_detected": is_pattern_daa,
        "algorithm_leak": "double-and-add" if is_pattern_daa else "unknown",
    }


def differential_power_analysis(
    traces: list[PowerTrace], leakage_model: str = "hamming_weight"
) -> dict:
    """Differential Power Analysis (DPA) attack helper.

    DPA uses statistical correlation between power consumption
    and intermediate values to recover secrets.

    Args:
        traces: Multiple power traces.
        leakage_model: Model for leakage (hamming_weight, hamming_distance).

    Returns:
        DPA analysis results.

    Example:
        >>> result = differential_power_analysis(traces, "hamming_weight")
    """
    results = {
        "trace_count": len(traces),
        "leakage_model": leakage_model,
        "feasible": len(traces) >= 100,
    }

    if len(traces) < 100:
        results["confidence"] = "low"
    else:
        results["confidence"] = "medium"

    return results


def template_attack(
    profile_traces: list[PowerTrace], attack_traces: list[PowerTrace]
) -> dict:
    """Template attack helper for side-channel attacks.

    Template attacks build a profile of device behavior and
    use it to match against attack traces.

    Args:
        profile_traces: Traces for building template.
        attack_traces: Traces for matching.

    Returns:
        Template attack assessment.

    Example:
        >>> result = template_attack(profile, attack)
    """
    results = {
        "profile_traces": len(profile_traces),
        "attack_traces": len(attack_traces),
        "attack_feasible": len(profile_traces) >= 20 and len(attack_traces) >= 5,
        "required_profile": 20,
        "required_attack": 5,
    }

    if results["attack_feasible"]:
        results["confidence"] = "high"
    else:
        results["confidence"] = "low"

    return results


def electromagnetic_analysis(
    em_traces: list[PowerTrace], location: str = "near"
) -> dict:
    """Electromagnetic (EM) attack analysis.

    EM emanation can be used for both SPA and DPA attacks.

    Args:
        em_traces: EM emission traces.
        location: Measurement location (near/far).

    Returns:
        EM attack feasibility.

    Example:
        >>> result = electromagnetic_analysis(em_traces, "near")
    """
    results = {
        "trace_count": len(em_traces),
        "measurement_location": location,
        "attack_vector": "EM emanation",
        "countermeasure": "EM shielding or blinding recommended",
    }

    return results


def timing_attack_analysis(timings: list[float], expected_bits: int = 256) -> dict:
    """Timing attack analysis on scalar multiplication.

    Args:
        timings: Timing measurements.
        expected_bits: Expected bit length of secret.

    Returns:
        Timing attack assessment.

    Example:
        >>> result = timing_attack_analysis(times, 256)
    """
    if len(timings) < 10:
        return {"error": "Insufficient timing samples"}

    import statistics

    mean = statistics.mean(timings)
    stdev = statistics.stdev(timings) if len(timings) > 1 else 0
    variance_ratio = stdev / mean if mean > 0 else 0

    results = {
        "samples": len(timings),
        "mean_time": mean,
        "stdev": stdev,
        "variance_ratio": variance_ratio,
        "leak_suspected": variance_ratio > 0.1,
        "bits_per_sample_estimate": variance_ratio * expected_bits,
    }

    return results


def cache_attack_analysis(
    access_patterns: list[list[int]], window_size: int = 4
) -> dict:
    """Cache timing attack analysis.

    Cache attacks exploit data-dependent cache access patterns
    in table-based implementations.

    Args:
        access_patterns: Memory access patterns.
        window_size: Window for pattern analysis.

    Returns:
        Cache attack assessment.

    Example:
        >>> result = cache_attack_analysis(access_patterns)
    """
    results = {
        "patterns_count": len(access_patterns),
        "window_size": window_size,
        "attack_feasible": len(access_patterns) >= 10,
    }

    unique_accesses = []
    for pattern in access_patterns:
        if pattern:
            unique_accesses.append(len(set(pattern)))

    if unique_accesses:
        results["avg_unique_accesses"] = sum(unique_accesses) / len(unique_accesses)

    return results


def detect_protected_implementation(implementation_type: str) -> dict:
    """Detect if implementation has side-channel protections.

    Args:
        implementation_type: Type of implementation.

    Returns:
        Protection assessment.

    Example:
        >>> result = detect_protected_implementation("libsecp256k1")
    """
    protections = {
        "libsecp256k1": {
            "timing_resistant": True,
            "power_resistant": True,
            "cache_resistant": True,
            "uses": ["Montgomery ladder", "Point blinding", "Scalar blinding"],
        },
        "openssl": {
            "timing_resistant": True,
            "power_resistant": False,
            "cache_resistant": "partial",
            "uses": ["BN_mod_mul"],
        },
        "mbedtls": {
            "timing_resistant": True,
            "power_resistant": False,
            "cache_resistant": True,
            "uses": ["Fixed window", "Cache-aware"],
        },
        "custom": {
            "timing_resistant": False,
            "power_resistant": False,
            "cache_resistant": False,
            "uses": [],
        },
    }

    return protections.get(
        implementation_type,
        {
            "timing_resistant": "unknown",
            "power_resistant": "unknown",
            "cache_resistant": "unknown",
            "uses": [],
        },
    )


def recommend_countermeasures() -> dict:
    """Recommend side-channel countermeasures.

    Returns:
        Countermeasure recommendations.

    Example:
        >>> recs = recommend_countermeasures()
    """
    return {
        "scalar_multiplication": [
            "Use Montgomery ladder (constant-time)",
            "Implement point blinding (randomize point)",
            "Implement scalar blinding (add random multiple of n)",
        ],
        "field_operations": [
            "Use constant-time modular arithmetic",
            "Avoid conditional branches on secret values",
            "Use unified formulas for point operations",
        ],
        "protocol_level": [
            "Randomize nonce with RFC 6979",
            "Include context in signed message",
            "Use domain separation",
        ],
        "hardware": [
            "EM shielding",
            "Power supply filtering",
            "Random delay insertion",
        ],
    }


def analyze_trace_correlation(trace1: list[float], trace2: list[float]) -> float:
    """Calculate correlation between two traces.

    Args:
        trace1: First trace.
        trace2: Second trace.

    Returns:
        Correlation coefficient.

    Example:
        >>> corr = analyze_trace_correlation(t1, t2)
    """
    if len(trace1) != len(trace2):
        return 0.0

    n = len(trace1)
    mean1 = sum(trace1) / n
    mean2 = sum(trace2) / n

    cov = sum((trace1[i] - mean1) * (trace2[i] - mean2) for i in range(n))
    std1 = sum((x - mean1) ** 2 for x in trace1) ** 0.5
    std2 = sum((x - mean2) ** 2 for x in trace2) ** 0.5

    if std1 == 0 or std2 == 0:
        return 0.0

    return cov / (std1 * std2)
