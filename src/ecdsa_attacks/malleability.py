from __future__ import annotations


def detect_malleability(s: int, n: int) -> bool:
    """Check if signature is malleable (non-canonical).

    In ECDSA, both (r, s) and (r, n-s) are valid signatures.
    This is signature malleability.

    Args:
        s: s component of signature.
        n: Curve order.

    Returns:
        True if signature is malleable.

    Example:
        >>> is_malleable = detect_malleability(s, n)
    """
    return s > n // 2


def normalize_to_low_s(s: int, n: int) -> int:
    """Normalize signature to low-S (BIP-62) canonical form.

    Args:
        s: s component.
        n: Curve order.

    Returns:
        Normalized s value.

    Example:
        >>> s_canonical = normalize_to_low_s(s, n)
    """
    if s > n // 2:
        return n - s
    return s


def generate_malleable_variant(r: int, s: int, n: int) -> tuple[int, int]:
    """Generate the malleable variant of a signature.

    Args:
        r: r component.
        s: s component.
        n: Curve order.

    Returns:
        Tuple of (r, n-s).

    Example:
        >>> r_malleable, s_malleable = generate_malleable_variant(r, s, n)
    """
    return (r, n - s)


def is_canonical_signature(r: int, s: int, n: int) -> bool:
    """Check if signature is in canonical (low-S) form.

    Args:
        r: r component.
        s: s component.
        n: Curve order.

    Returns:
        True if signature is canonical.

    Example:
        >>> canonical = is_canonical_signature(r, s, n)
    """
    return s <= n // 2 and 1 <= r < n and 1 <= s < n


def analyze_signature_canonicality(signatures: list[dict], n: int) -> dict:
    """Analyze collection of signatures for malleability.

    Args:
        signatures: List of signature dicts.
        n: Curve order.

    Returns:
        Analysis results.

    Example:
        >>> results = analyze_signature_canonicality(sigs, n)
    """
    results = {
        "total": len(signatures),
        "canonical": 0,
        "malleable": 0,
        "invalid": 0,
        "malleable_indices": [],
    }

    for i, sig in enumerate(signatures):
        r = sig.get("r")
        s = sig.get("s")

        if r is None or s is None:
            results["invalid"] += 1
            continue

        if isinstance(r, str):
            r = int(r, 0)
        if isinstance(s, str):
            s = int(s, 0)

        if not (1 <= r < n and 1 <= s < n):
            results["invalid"] += 1
            continue

        if detect_malleability(s, n):
            results["malleable"] += 1
            results["malleable_indices"].append(i)
        else:
            results["canonical"] += 1

    return results


def exploit_malleability_for_replay(original_sig: dict, n: int) -> dict:
    """Create replayable variants using malleability.

    Args:
        original_sig: Original signature.
        n: Curve order.

    Returns:
        Dictionary with alternative signatures.

    Example:
        >>> variants = exploit_malleability_for_replay(sig, n)
    """
    r = original_sig.get("r")
    s = original_sig.get("s")

    if r is None or s is None:
        return {"error": "Invalid signature"}

    if isinstance(r, str):
        r = int(r, 0)
    if isinstance(s, str):
        s = int(s, 0)

    variants = {
        "original": {"r": r, "s": s},
        "normalized": {"r": r, "s": normalize_to_low_s(s, n)},
    }

    if detect_malleability(s, n):
        variants["malleable"] = {"r": r, "s": n - s}

    return variants


def detect_transaction_malleability(
    signatures: list[dict], n: int, tx_hashes: list[str]
) -> dict:
    """Detect transaction malleability in blockchain context.

    Args:
        signatures: List of transaction signatures.
        n: Curve order.
        tx_hashes: Transaction hashes.

    Returns:
        Malleability analysis.

    Example:
        >>> analysis = detect_transaction_malleability(sigs, n, hashes)
    """
    if len(signatures) != len(tx_hashes):
        return {"error": "Signature count mismatch"}

    results = {
        "total_transactions": len(signatures),
        "malleable_txs": [],
        "unique_hashes": set(),
        "collision_risks": [],
    }

    for i, (sig, tx_hash) in enumerate(zip(signatures, tx_hashes)):
        results["unique_hashes"].add(tx_hash)

        r = sig.get("r")
        s = sig.get("s")

        if r is None or s is None:
            continue

        if isinstance(r, str):
            r = int(r, 0)
        if isinstance(s, str):
            s = int(s, 0)

        if detect_malleability(s, n):
            results["malleable_txs"].append(
                {
                    "tx_index": i,
                    "tx_hash": tx_hash,
                    "original_s": s,
                    "malleable_s": n - s,
                }
            )

    if len(results["unique_hashes"]) < len(tx_hashes):
        results["collision_risks"].append("Duplicate hash detected")

    results["unique_hashes"] = len(results["unique_hashes"])

    return results


def validate_bip62_compliance(signature: dict, n: int) -> dict:
    """Check BIP-62 (Low S) malleability fix compliance.

    Args:
        signature: Signature to check.
        n: Curve order.

    Returns:
        Compliance assessment.

    Example:
        >>> compliance = validate_bip62_compliance(sig, n)
    """
    r = signature.get("r")
    s = signature.get("s")

    if r is None or s is None:
        return {"compliant": False, "reason": "Missing signature components"}

    if isinstance(r, str):
        r = int(r, 0)
    if isinstance(s, str):
        s = int(s, 0)

    is_malleable = detect_malleability(s, n)
    is_canonical = is_canonical_signature(r, s, n)

    return {
        "compliant": not is_malleable,
        "is_canonical": is_canonical,
        "is_malleable": is_malleable,
        "fix": "Use low-S normalization (s <= n/2)"
        if is_malleable
        else "Signature is compliant",
    }


def generate_non_malleable_signature(r: int, s: int, n: int) -> tuple[int, int]:
    """Generate a non-malleable signature variant.

    Args:
        r: r component.
        s: s component.
        n: Curve order.

    Returns:
        Canonical (non-malleable) signature.

    Example:
        >>> r_canonical, s_canonical = generate_non_malleable_signature(r, s, n)
    """
    if detect_malleability(s, n):
        return (r, normalize_to_low_s(s, n))
    return (r, s)


def check_signature_forgery_via_malleability(
    claimed_sig: dict, observed_sig: dict, n: int
) -> dict:
    """Check if a signature could be forged via malleability.

    Args:
        claimed_sig: The claimed valid signature.
        observed_sig: The observed signature.
        n: Curve order.

    Returns:
        Forgery assessment.

    Example:
        >>> assessment = check_signature_forgery_via_malleability(claimed, observed, n)
    """
    r1 = claimed_sig.get("r")
    s1 = claimed_sig.get("s")
    r2 = observed_sig.get("r")
    s2 = observed_sig.get("s")

    if None in [r1, s1, r2, s2]:
        return {"error": "Missing signature components"}

    if isinstance(r1, str):
        r1 = int(r1, 0)
    if isinstance(s1, str):
        s1 = int(s1, 0)
    if isinstance(r2, str):
        r2 = int(r2, 0)
    if isinstance(s2, str):
        s2 = int(s2, 0)

    if r1 != r2:
        return {"forgery_via_malleability": False, "reason": "Different r values"}

    if s1 == s2:
        return {"forgery_via_malleability": False, "reason": "Identical signatures"}

    s_malleable = n - s1
    if s2 == s_malleable:
        return {
            "forgery_via_malleability": True,
            "type": "malleability_variant",
            "original_s": s1,
            "forged_s": s2,
            "fix": "Enforce low-S normalization",
        }

    return {"forgery_via_malleability": False, "reason": "Not a malleability variant"}
