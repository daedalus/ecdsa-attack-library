from __future__ import annotations


def detect_rogue_key_in_multisig(
    participant_pubkeys: list[tuple[int, int]],
    aggregate_pubkey: tuple[int, int],
    G: tuple[int, int],
    p: int,
) -> dict | None:
    """Detect rogue key attack in multisig setup.

    Args:
        participant_pubkeys: List of participant public keys.
        aggregate_pubkey: Aggregated multisig key.
        G: Generator point.
        p: Field prime.

    Returns:
        Attack detection or None.

    Example:
        >>> result = detect_rogue_key_in_multisig(pubs, agg, G, p)
    """
    from ecdsa_attacks.implementation import point_add

    if len(participant_pubkeys) < 2:
        return None

    for rogue_index in range(len(participant_pubkeys)):
        remaining_sum = None
        for i, pk in enumerate(participant_pubkeys):
            if i != rogue_index:
                remaining_sum = point_add(remaining_sum, pk, p)

        if remaining_sum is None:
            continue

        if remaining_sum[0] == aggregate_pubkey[0]:
            return {
                "attack_type": "rogue_key",
                "rogue_index": rogue_index,
                "confidence": "high",
            }

    return {"attack_type": "none", "confidence": "high"}


def analyze_threshold_signature_sharing(n: int, t: int, participants: int) -> dict:
    """Analyze threshold signature security parameters.

    Args:
        n: Total participants.
        t: Threshold required.
        participants: Current active participants.

    Returns:
        Security analysis.

    Example:
        >>> result = analyze_threshold_signature_sharing(5, 3, 5)
    """
    results = {
        "total_participants": n,
        "threshold": t,
        "active_participants": participants,
        "threshold_met": participants >= t,
        "security_level": "unknown",
    }

    if t > n // 2:
        results["security_level"] = "high"
    elif t >= n // 2:
        results["security_level"] = "medium"
    else:
        results["security_level"] = "low"

    results["collusion_needed"] = t
    results["byzantine_tolerance"] = n - t

    return results


def detect_partial_signature_leak(
    partial_sigs: list[dict], n: int, threshold: int
) -> dict | None:
    """Detect partial signature leakage in threshold scheme.

    Args:
        partial_sigs: Partial signatures from participants.
        n: Curve order.
        threshold: Required threshold.

    Returns:
        Leak detection or None.

    Example:
        >>> result = detect_partial_signature_leak(partials, n, 3)
    """
    if len(partial_sigs) < threshold:
        return None

    r_values = []
    for sig in partial_sigs:
        r = sig.get("r")
        if r is not None:
            r_values.append(r)

    if len(set(r_values)) == len(r_values):
        return {"leak_detected": False, "r_values_unique": True}

    return {
        "leak_detected": True,
        "duplicate_r_count": len(r_values) - len(set(r_values)),
        "note": "Duplicate r values indicate nonce reuse",
    }


def analyze_commitment_phase(
    commitments: list[dict], challenge: bytes | None
) -> dict:
    """Analyze Schnorr-style commitment phase security.

    Args:
        commitments: List of commitment points.
        challenge: Optional challenge bytes.

    Returns:
        Phase analysis.

    Example:
        >>> result = analyze_commitment_phase(commitments, challenge)
    """
    results = {
        "commitment_count": len(commitments),
        "unique_commitments": len(
            set(c.get("point") for c in commitments if c.get("point"))
        ),
        "challenge_required": challenge is not None,
    }

    if results["commitment_count"] != results["unique_commitments"]:
        results["duplicate_commitments"] = True
    else:
        results["duplicate_commitments"] = False

    return results


def detect_mu_sig_weakness(
    pubkeys: list[tuple[int, int]], agg_pubkey: tuple[int, int], L: bytes
) -> dict:
    """Detect MuSig vulnerabilities.

    Args:
        pubkeys: List of participant public keys.
        agg_pubkey: Aggregated public key.
        L: Transcript hash.

    Returns:
        Vulnerability analysis.

    Example:
        >>> result = detect_mu_sig_weakness(pubs, agg, L)
    """
    results = {
        "participant_count": len(pubkeys),
        "transcript_hash": L.hex() if L else None,
        "correct_aggregation": True,
        "issues": [],
    }

    if len(pubkeys) < 2:
        results["issues"].append("Single participant")

    if len(set(pubkeys)) != len(pubkeys):
        results["issues"].append("Duplicate public keys detected")
        results["correct_aggregation"] = False

    return results


def analyze_threshold_key_generation(
    shares: list[dict], threshold: int, total_shares: int
) -> dict:
    """Analyze threshold key generation security.

    Args:
        shares: Distributed key shares.
        threshold: Required shares to reconstruct.
        total_shares: Total shares distributed.

    Returns:
        Key generation analysis.

    Example:
        >>> result = analyze_threshold_key_generation(shares, 3, 5)
    """
    results = {
        "total_shares": total_shares,
        "threshold": threshold,
        "shares_received": len(shares),
        "reconstruction_possible": len(shares) >= threshold,
    }

    if len(shares) < threshold:
        results["missing_shares"] = threshold - len(shares)

    share_ids = [s.get("share_id") for s in shares]
    if len(set(share_ids)) != len(share_ids):
        results["duplicate_shares"] = True

    return results


def detect_shamir_secret_sharing_weakness(
    secret_shares: list[int], threshold: int, prime: int
) -> dict | None:
    """Detect Shamir secret sharing vulnerabilities.

    Args:
        secret_shares: Share values.
        threshold: Threshold for reconstruction.
        prime: Prime modulus.

    Returns:
        Weakness detection or None.

    Example:
        >>> result = detect_shamir_secret_sharing_weakness(shares, 3, p)
    """
    if len(secret_shares) < threshold:
        return None

    if len(set(secret_shares)) != len(secret_shares):
        return {
            "weakness": "duplicate_shares",
            "severity": "high",
            "note": "Duplicate shares can leak information",
        }

    zero_share_count = sum(1 for s in secret_shares if s == 0)
    if zero_share_count > 0:
        return {
            "weakness": "zero_share",
            "severity": "medium",
            "note": "Zero shares indicate potential implementation issue",
        }

    return {"weakness": "none", "severity": "none"}


def analyze_broadcast_channel_attack(
    signatures: list[dict], participants: list[str], expected_count: int
) -> dict:
    """Analyze broadcast channel vulnerabilities in threshold signing.

    Args:
        signatures: Signatures received.
        participants: Participant identifiers.
        expected_count: Expected signature count.

    Returns:
        Attack analysis.

    Example:
        >>> result = analyze_broadcast_channel_attack(sigs, parts, 5)
    """
    results = {
        "expected_signatures": expected_count,
        "received_signatures": len(signatures),
        "participants": len(participants),
        "all_received": len(signatures) >= expected_count,
    }

    signer_ids = [s.get("signer_id") for s in signatures]
    duplicate_signers = len(signer_ids) - len(set(signer_ids))

    if duplicate_signers > 0:
        results["duplicate_signers"] = duplicate_signers
        results["attack_possible"] = True

    return results


def recommend_threshold_protections() -> dict:
    """Recommend threshold signature protections.

    Returns:
        Protection recommendations.

    Example:
        >>> recs = recommend_threshold_protections()
    """
    return {
        "key_generation": [
            "Use verifiable secret sharing (VSS)",
            "Include proof of correct share generation",
            "Use DKG (Distributed Key Generation)",
        ],
        "signing_phase": [
            "Use commit-then-challenge-response",
            "Include all participant commitments",
            "Require full threshold for signing",
        ],
        "aggregation": [
            "Use MuSig2 or similar provably secure aggregation",
            "Include transcript hash verification",
            "Verify aggregate key with all participants",
        ],
        "broadcast": [
            "Use authenticated broadcast channels",
            "Include sender verification",
            "Implement message authenticity",
        ],
    }
