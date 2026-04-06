from __future__ import annotations


def signature_multiplication_attack(
    sig1: tuple[int, int], sig2: tuple[int, int], n: int
) -> dict | None:
    """Analyze signature multiplication vulnerability.

    When s1 * s2 mod n has special properties.

    Args:
        sig1: First signature (r1, s1).
        sig2: Second signature (r2, s2).
        n: Curve order.

    Returns:
        Attack analysis.

    Example:
        >>> result = signature_multiplication_attack(sig1, sig2, n)
    """
    r1, s1 = sig1
    r2, s2 = sig2

    from math import gcd

    g1 = gcd(s1, n)
    g2 = gcd(s2, n)

    results = {
        "s1_factors": g1,
        "s2_factors": g2,
        "has_common_factor": g1 > 1 and g2 > 1,
        "attack_possible": False,
    }

    if g1 > 1 or g2 > 1:
        results["attack_possible"] = True
        results["leak_type"] = "s_multiplication"

    return results


def detect_signature_homomorphic_attack(
    signatures: list[dict], pubkey: tuple[int, int], G: tuple[int, int], n: int
) -> dict | None:
    """Detect homomorphic signature attack.

    Args:
        signatures: Collection of signatures.
        pubkey: Public key.
        G: Generator point.
        n: Curve order.

    Returns:
        Attack detection or None.

    Example:
        >>> result = detect_signature_homomorphic_attack(sigs, pk, G, n)
    """
    if len(signatures) < 2:
        return None

    results = {
        "homomorphic_property_detected": False,
        "attack_type": "existential_forgery",
    }

    h1 = signatures[0].get("message_hash")
    h2 = signatures[1].get("message_hash")

    if h1 is not None and h2 is not None:
        if isinstance(h1, str):
            h1 = int(h1, 0)
        if isinstance(h2, str):
            h2 = int(h2, 0)

        if h1 == h2:
            results["homomorphic_property_detected"] = True

    return results


def analyze_scalar_multiplication_leakage(
    r1: int, r2: int, s1: int, s2: int, h1: int, h2: int, n: int
) -> dict | None:
    """Analyze leakage from scalar multiplication properties.

    Args:
        r1, r2: r values.
        s1, s2: s values.
        h1, h2: message hashes.
        n: Curve order.

    Returns:
        Leakage analysis.

    Example:
        >>> result = analyze_scalar_multiplication_leakage(r1, r2, s1, s2, h1, h2, n)
    """
    try:
        s1_inv = pow(s1, -1, n)
        s2_inv = pow(s2, -1, n)

        k1_coeff = (s1_inv * r1) % n
        k2_coeff = (s2_inv * r2) % n

        ratio = (k1_coeff * pow(k2_coeff, -1, n)) % n

        if ratio != 1:
            return {
                "leakage_detected": True,
                "k_ratio": ratio,
                "attack_type": "scalar_multiplication",
            }
    except ValueError:
        pass

    return None


def detect_differential_signature_attack(
    sig_original: dict, sig_modified: dict, n: int
) -> dict:
    """Detect differential signature attack patterns.

    Args:
        sig_original: Original signature.
        sig_modified: Modified signature.
        n: Curve order.

    Returns:
        Attack analysis.

    Example:
        >>> result = detect_differential_signature_attack(orig, mod, n)
    """
    r1 = sig_original.get("r")
    r2 = sig_modified.get("r")
    s1 = sig_original.get("s")
    s2 = sig_modified.get("s")

    results = {
        "r_changed": r1 != r2,
        "s_changed": s1 != s2,
        "delta_s": abs(s1 - s2) % n if s1 and s2 else 0,
        "attack_type": "unknown",
    }

    if r1 == r2 and s1 != s2:
        results["attack_type"] = "nonce_correlation"
    elif r1 != r2 and s1 == s2:
        results["attack_type"] = "message_correlation"
    elif r1 != r2 and s1 != s2:
        results["attack_type"] = "full_correlation"

    return results


def analyze_signature_chaining(signatures: list[dict], n: int) -> dict:
    """Analyze signature chaining vulnerabilities.

    Args:
        signatures: Chain of signatures.
        n: Curve order.

    Returns:
        Chaining analysis.

    Example:
        >>> result = analyze_signature_chaining(sigs, n)
    """
    results = {
        "chain_length": len(signatures),
        "r_sequence": [],
        "s_pattern": "unknown",
    }

    for sig in signatures:
        r = sig.get("r")
        if r is not None:
            if isinstance(r, str):
                r = int(r, 0)
            results["r_sequence"].append(r % n)

    if len(results["r_sequence"]) > 1:
        if results["r_sequence"][-1] == results["r_sequence"][0]:
            results["s_pattern"] = "cyclic"
        elif all(
            results["r_sequence"][i] < results["r_sequence"][i + 1]
            for i in range(len(results["r_sequence"]) - 1)
        ):
            results["s_pattern"] = "increasing"
        else:
            results["s_pattern"] = "random"

    return results


def detect_signature_collision_attack(
    signatures: list[dict], messages: list[int]
) -> dict | None:
    """Detect signature-message collision attack.

    Args:
        signatures: Signatures.
        messages: Corresponding messages.

    Returns:
        Collision detection or None.

    Example:
        >>> result = detect_signature_collision_attack(sigs, msgs)
    """
    if len(signatures) != len(messages):
        return None

    msg_to_sigs = {}
    for sig, msg in zip(signatures, messages):
        if msg not in msg_to_sigs:
            msg_to_sigs[msg] = []
        msg_to_sigs[msg].append(sig)

    collisions = {msg: sigs for msg, sigs in msg_to_sigs.items() if len(sigs) > 1}

    if collisions:
        return {
            "collision_detected": True,
            "collision_count": len(collisions),
            "attack_type": "message_collision",
        }

    return None


def analyze_batch_signature_vulnerability(signatures: list[dict], n: int) -> dict:
    """Analyze batch signature vulnerabilities.

    Args:
        signatures: Batch of signatures.
        n: Curve order.

    Returns:
        Batch analysis.

    Example:
        >>> result = analyze_batch_signature_vulnerability(sigs, n)
    """
    results = {"batch_size": len(signatures), "r_values": [], "s_values": []}

    for sig in signatures:
        r = sig.get("r")
        s = sig.get("s")
        if r is not None and s is not None:
            if isinstance(r, str):
                r = int(r, 0)
            if isinstance(s, str):
                s = int(s, 0)
            results["r_values"].append(r % n)
            results["s_values"].append(s % n)

    results["unique_r"] = len(set(results["r_values"]))

    if results["unique_r"] < len(signatures):
        results["nonce_reuse_in_batch"] = True

    return results


def recommend_multiplication_fixes() -> dict:
    """Recommend fixes for signature multiplication vulnerabilities.

    Returns:
        Fix recommendations.

    Example:
        >>> recs = recommend_multiplication_fixes()
    """
    return {
        "nonce_generation": [
            "Use unique random nonces per signature",
            "Never reuse nonces in batch signing",
            "Include message context in nonce",
        ],
        "signature_verification": [
            "Verify all signatures before accepting",
            "Check signature validity independently",
            "Use canonical signature format (low-S)",
        ],
        "batch_signing": [
            "Sign each message separately",
            "Use commitment schemes",
            "Include batch identifier in each nonce",
        ],
        "general": [
            "Use deterministic RFC 6979 nonce",
            "Include domain separation",
            "Validate all inputs",
        ],
    }
