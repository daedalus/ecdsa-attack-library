try:
    from gmpy2 import mpz

    GMPY2_AVAILABLE = True
except ImportError:
    GMPY2_AVAILABLE = False


def _to_mpz(x: int) -> "mpz":
    if GMPY2_AVAILABLE:
        return mpz(x)
    return x


def fault_signature_delta(sig1: int, sig2: int, n: int) -> int:
    """Compute delta between two potentially faulty signatures.

    Fault injection attacks can cause the signature computation to
    produce incorrect values. The difference between signatures can
    reveal information about the private key or nonce.

    Args:
        sig1: First s value.
        sig2: Second s value.
        n: Curve order.

    Returns:
        The difference between signatures.

    Example:
        >>> delta = fault_signature_delta(s1, s2, n)
    """
    return (sig1 - sig2) % n


def analyze_fault_patterns(
    signatures: list[dict], pubkey: tuple[int, int], G: tuple[int, int], n: int, p: int
) -> dict:
    """Analyze patterns in potentially fault-injected signatures.

    This is a simplified analysis. Real fault attacks require physical
    access and careful fault injection.

    Args:
        signatures: List of signature dicts with 'r', 's', 'message_hash'.
        pubkey: Public key (Qx, Qy).
        G: Generator point.
        n: Curve order.
        p: Field prime.

    Returns:
        Dictionary of analysis results.

    Example:
        >>> results = analyze_fault_patterns(sigs, pubkey, G, n, p)
    """
    from ecdsa_attacks.implementation import verify_signature

    results = {
        "total_signatures": len(signatures),
        "verified_valid": 0,
        "verified_invalid": 0,
        "potential_faults": [],
        "s_distribution": [],
    }

    s_values = []
    for i, sig in enumerate(signatures):
        r = sig.get("r")
        s = sig.get("s")
        h = sig.get("message_hash")

        if r is None or s is None or h is None:
            continue

        if isinstance(r, str):
            r = int(r, 0)
        if isinstance(s, str):
            s = int(s, 0)
        if isinstance(h, str):
            h = int(h, 0)

        s_values.append(s)

        valid = verify_signature(pubkey, r, s, h, G, n, p)
        if valid:
            results["verified_valid"] += 1
        else:
            results["verified_invalid"] += 1
            results["potential_faults"].append(i)

    if s_values:
        results["s_distribution"] = {
            "min": min(s_values),
            "max": max(s_values),
            "unique_count": len(set(s_values)),
        }

    return results


def detect_safe_error_analysis(signatures: list[dict], n: int) -> list[dict]:
    """Detect safe-error fault analysis patterns.

    Safe-error attacks compare faulty signatures with correct ones
    to determine which operations leaked information.

    Args:
        signatures: List of signatures.
        n: Curve order.

    Returns:
        List of potential safe-error patterns.

    Example:
        >>> patterns = detect_safe_error_analysis(sigs, n)
    """
    patterns = []

    r_to_sigs = {}
    for i, sig in enumerate(signatures):
        r = sig.get("r")
        if r is None:
            continue
        if isinstance(r, str):
            r = int(r, 0)
        r_to_sigs.setdefault(r, []).append((i, sig.get("s")))

    for r, sig_list in r_to_sigs.items():
        if len(sig_list) > 1:
            s_values = [s for _, s in sig_list if s is not None]
            if len(set(s_values)) > 1:
                patterns.append(
                    {
                        "type": "safe_error_candidates",
                        "r": r,
                        "count": len(sig_list),
                        "s_variance": max(s_values) - min(s_values) if s_values else 0,
                    }
                )

    return patterns


def estimate_fault_leakage(original_sig: dict, faulty_sig: dict, n: int) -> dict:
    """Estimate information leakage from fault comparison.

    Args:
        original_sig: The correct signature.
        faulty_sig: The faulty signature.
        n: Curve order.

    Returns:
        Dictionary with leakage estimate.

    Example:
        >>> leakage = estimate_fault_leakage(correct_sig, faulty_sig, n)
    """
    r1 = original_sig.get("r")
    r2 = faulty_sig.get("r")
    s1 = original_sig.get("s")
    s2 = faulty_sig.get("s")

    result = {
        "r_changed": r1 != r2,
        "s_changed": s1 != s2,
        "delta_s": abs(s1 - s2) if s1 and s2 else None,
    }

    if r1 == r2 and s1 != s2:
        result["leakage_type"] = "nonce_leak"
        result["severity"] = "high"
    elif r1 != r2:
        result["leakage_type"] = "point_leak"
        result["severity"] = "critical"
    else:
        result["leakage_type"] = "none_detected"
        result["severity"] = "none"

    return result


def simulate_fault_injection(
    k: int, fault_bit: int, G: tuple[int, int], n: int, p: int
) -> tuple[int, int] | None:
    """Simulate a fault injection during scalar multiplication.

    This is a research utility for understanding fault attack effects.

    Args:
        k: The scalar (nonce).
        fault_bit: The bit position to flip.
        G: Generator point.
        n: Curve order.
        p: Field prime.

    Returns:
        The faulty R point, or None.

    Warning:
        This is for educational/research purposes only.
    """
    from ecdsa_attacks.implementation import scalar_mul

    k_faulty = k ^ (1 << fault_bit)
    return scalar_mul(k_faulty, G, p)
