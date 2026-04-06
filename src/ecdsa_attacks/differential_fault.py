from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass
class FaultSignature:
    """Signature with potential fault injection."""

    r: int
    s: int
    message_hash: int
    is_faulty: bool = False
    fault_type: str | None = None


def detect_fault_signature(
    correct_sig: tuple[int, int], faulty_sig: tuple[int, int], n: int
) -> dict:
    """Detect if a signature was produced with fault injection.

    Args:
        correct_sig: Known correct signature.
        faulty_sig: Suspected faulty signature.
        n: Curve order.

    Returns:
        Fault detection analysis.

    Example:
        >>> result = detect_fault_signature(correct, faulty, n)
    """
    r1, s1 = correct_sig
    r2, s2 = faulty_sig

    results = {
        "r_changed": r1 != r2,
        "s_changed": s1 != s2,
        "delta_r": abs(r1 - r2) % n if r1 != r2 else 0,
        "delta_s": abs(s1 - s2) % n if s1 != s2 else 0,
    }

    if r1 == r2 and s1 != s2:
        results["fault_type"] = "nonce_leak"
        results["leakage_severity"] = "high"
    elif r1 != r2:
        results["fault_type"] = "point_leak"
        results["leakage_severity"] = "critical"
    elif r1 == r2 and s1 == s2:
        results["fault_type"] = "no_fault"
        results["leakage_severity"] = "none"
    else:
        results["fault_type"] = "unknown"
        results["leakage_severity"] = "unknown"

    return results


def safe_error_attack(
    signatures: list[FaultSignature],
    pubkey: tuple[int, int],
    G: tuple[int, int],
    n: int,
    p: int,
) -> dict:
    """Safe-error attack analysis.

    Safe-error attacks compare faulty vs correct signatures to
    determine which operations contribute to secret data.

    Args:
        signatures: Collection of signatures (some faulty).
        pubkey: Public key.
        G: Generator point.
        n: Curve order.
        p: Field prime.

    Returns:
        Attack analysis results.

    Example:
        >>> result = safe_error_attack(sigs, pubkey, G, n, p)
    """
    results = {
        "total_signatures": len(signatures),
        "faulty_count": sum(1 for s in signatures if s.is_faulty),
        "r_comparisons": [],
        "s_statistics": [],
    }

    for sig in signatures:
        if sig.is_faulty:
            results["s_statistics"].append(sig.s)

    if results["s_statistics"]:
        s_min = min(results["s_statistics"])
        s_max = max(results["s_statistics"])
        results["s_range"] = s_max - s_min

    return results


def bellcore_attack(
    correct_sig: tuple[int, int],
    faulty_sig: tuple[int, int],
    pubkey: tuple[int, int],
    G: tuple[int, int],
    n: int,
) -> int | None:
    """Bellcore fault attack on ECDSA.

    The Bellcore attack uses the difference between correct and
    faulty signatures to recover the private key.

    Args:
        correct_sig: Correct signature (r, s).
        faulty_sig: Faulty signature (r', s').
        pubkey: Public key (Qx, Qy).
        G: Generator point.
        n: Curve order.

    Returns:
        Recovered private key or None.

    Example:
        >>> d = bellcore_attack(correct, faulty, pubkey, G, n)
    """
    r, s = correct_sig
    r_f, s_f = faulty_sig

    if r != r_f:
        return None

    if s == s_f:
        return None

    from ecdsa_attacks.implementation import scalar_mul

    try:
        delta_s = (s - s_f) % n
        s_inv = pow(s, -1, n)

        for k_guess in range(1, min(n, 10000)):
            h = (s_f * k_guess * s_inv) % n

            R_f = scalar_mul(k_guess, G, n)
            if R_f is None:
                continue

            r_check = R_f[0] % n
            if r_check == r_f:
                d = ((s * k_guess - h) * pow(r, -1, n)) % n
                return d
    except:
        pass

    return None


def differential_fault_analysis(signatures: list[dict], n: int) -> dict:
    """Differential Fault Analysis (DFA) on ECDSA signatures.

    DFA uses the difference between multiple faulty signatures
    to extract information about the private key.

    Args:
        signatures: Collection of signatures.
        n: Curve order.

    Returns:
        DFA analysis results.

    Example:
        >>> results = differential_fault_analysis(sigs, n)
    """
    results = {"signature_count": len(signatures), "r_groups": {}, "s_differences": []}

    r_to_sigs = {}
    for i, sig in enumerate(signatures):
        r = sig.get("r")
        s = sig.get("s")
        if r is not None and s is not None:
            if isinstance(r, str):
                r = int(r, 0)
            if isinstance(s, str):
                s = int(s, 0)
            if r not in r_to_sigs:
                r_to_sigs[r] = []
            r_to_sigs[r].append(s)

    for r, s_values in r_to_sigs.items():
        if len(s_values) > 1:
            results["r_groups"][r] = len(s_values)
            for i in range(len(s_values)):
                for j in range(i + 1, len(s_values)):
                    diff = abs(s_values[i] - s_values[j]) % n
                    results["s_differences"].append(diff)

    return results


def simulate_fault_injection(
    k: int, fault_model: str, G: tuple[int, int], n: int, d: int, h: int
) -> tuple[int, int] | None:
    """Simulate fault injection during signature generation.

    Args:
        k: Correct nonce.
        fault_model: Fault type (bit_flip, byte_skip, wrong_add).
        G: Generator point.
        n: Curve order.
        d: Private key.
        h: Message hash.

    Returns:
        Faulty signature (r, s) or None.

    Example:
        >>> faulty = simulate_fault_injection(k, "bit_flip", G, n, d, h)
    """
    from ecdsa_attacks.implementation import scalar_mul

    if fault_model == "bit_flip":
        k_faulty = k ^ (1 << random.randint(0, 255))
    elif fault_model == "byte_skip":
        k_bytes = k.to_bytes(32, "big")
        if len(k_bytes) > 1:
            k_bytes = k_bytes[:16] + k_bytes[17:]
        k_faulty = int.from_bytes(k_bytes[:32], "big")
    elif fault_model == "wrong_add":
        k_faulty = (k + random.randint(1, n // 256)) % n
    else:
        return None

    R = scalar_mul(k_faulty, G, n)
    if R is None:
        return None

    r = R[0] % n

    try:
        s = ((h + r * d) * pow(k_faulty, -1, n)) % n
        return (r, s)
    except:
        return None


def detect_fault_pattern(signature: dict, expected_s_range: tuple[int, int]) -> dict:
    """Detect if signature exhibits fault injection patterns.

    Args:
        signature: Signature to check.
        expected_s_range: Expected range for s component.

    Returns:
        Detection results.

    Example:
        >>> result = detect_fault_pattern(sig, (n//4, 3*n//4))
    """
    s = signature.get("s")

    if s is None:
        return {"fault_detected": False, "reason": "missing_s"}

    if isinstance(s, str):
        s = int(s, 0)

    min_s, max_s = expected_s_range

    results = {
        "s_value": s,
        "expected_range": expected_s_range,
        "in_range": min_s <= s <= max_s,
        "fault_detected": not (min_s <= s <= max_s),
        "pattern": "out_of_range",
    }

    if s == 0:
        results["fault_detected"] = True
        results["pattern"] = "zero_s"

    return results


def analyze_fault_distribution(signatures: list[FaultSignature], n: int) -> dict:
    """Analyze distribution of faulty signatures.

    Args:
        signatures: Collection of signatures.
        n: Curve order.

    Returns:
        Distribution analysis.

    Example:
        >>> analysis = analyze_fault_distribution(sigs, n)
    """
    s_values = []
    r_values = []

    for sig in signatures:
        s_values.append(sig.s)
        r_values.append(sig.r)

    results = {
        "total": len(signatures),
        "faulty": sum(1 for s in signatures if s.is_faulty),
        "s_distribution": {
            "min": min(s_values) if s_values else None,
            "max": max(s_values) if s_values else None,
            "unique": len(set(s_values)),
        },
        "r_distribution": {"unique": len(set(r_values))},
    }

    return results


def estimate_fault_injection_success_rate(
    num_attempts: int, num_successful: int
) -> dict:
    """Estimate fault injection success rate.

    Args:
        num_attempts: Total fault injection attempts.
        num_successful: Number of successful fault injections.

    Returns:
        Success rate analysis.

    Example:
        >>> rate = estimate_fault_injection_success_rate(100, 10)
    """
    success_rate = num_successful / num_attempts if num_attempts > 0 else 0

    return {
        "attempts": num_attempts,
        "successful": num_successful,
        "success_rate": success_rate,
        "feasibility": "high"
        if success_rate > 0.1
        else "medium"
        if success_rate > 0.01
        else "low",
    }


def recommend_fault_protections() -> dict:
    """Recommend protections against fault injection.

    Returns:
        Protection recommendations.

    Example:
        >>> recs = recommend_fault_protections()
    """
    return {
        "signature_verification": [
            "Verify signature after computation",
            "Check s != 0 and s < n",
            "Check r != 0 and r < n",
        ],
        "redundancy": [
            "Compute signature twice",
            "Verify before output",
            "Use constant-time verification",
        ],
        "hardware": [
            "Tamper detection",
            "Voltage glitch protection",
            "Clock glitch protection",
        ],
        "protocol": [
            "Include public key in message",
            "Use challenge-response",
            "Limit signature lifetime",
        ],
    }
