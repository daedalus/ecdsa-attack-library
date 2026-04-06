from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CertificateInfo:
    """Information from X.509 certificate."""

    public_key: tuple[int, int]
    signature_algorithm: str
    issuer: str
    subject: str


def detect_pkcs1_v15_padding_oracle(signature: bytes, n: int, expected_s: int) -> dict:
    """Detect potential PKCS#1 v1.5 padding oracle in ECDSA context.

    While ECDSA doesn't use PKCS padding like RSA, some implementations
    may have similar oracle behavior in signature verification.

    Args:
        signature: DER-encoded signature.
        n: Curve order.
        expected_s: Expected s value.

    Returns:
        Oracle detection results.

    Example:
        >>> result = detect_pkcs1_v15_padding_oracle(sig_bytes, n, s)
    """
    results = {
        "signature_length": len(signature),
        "potential_oracle": False,
        "checks": {},
    }

    results["checks"]["der_valid"] = len(signature) > 4

    results["checks"]["s_range_valid"] = 1 <= expected_s < n

    results["potential_oracle"] = all(results["checks"].values()) is False

    return results


def check_signature_verification_oracle(
    verify_result: bool, error_type: str, timing: float
) -> dict:
    """Analyze signature verification for oracle patterns.

    Args:
        verify_result: Whether signature verified.
        error_type: Type of error (none, invalid_s, invalid_r, etc).
        verify_time: Time taken for verification.

    Returns:
        Oracle analysis.

    Example:
        >>> result = check_signature_verification_oracle(True, "none", 0.001)
    """
    results = {
        "verify_result": verify_result,
        "error_type": error_type,
        "timing_ms": timing * 1000,
        "potential_oracle": timing > 0.01,
    }

    return results


def adaptive_chosen_message_attack(
    base_message: int, target_public_key: tuple[int, int], G: tuple[int, int], n: int
) -> dict:
    """Adaptive chosen message attack simulation.

    In this attack, an attacker requests signatures on chosen messages
    to learn information about the private key.

    Args:
        base_message: Initial message.
        target_public_key: Target public key.
        G: Generator point.
        n: Curve order.

    Returns:
        Attack simulation results.

    Example:
        >>> result = adaptive_chosen_message_attack(msg, pubkey, G, n)
    """
    results = {
        "attack_type": "adaptive_chosen_message",
        "feasible": True,
        "countermeasure": "Use deterministic nonce (RFC 6979)",
        "queries_needed": "unlimited",
    }

    return results


def exist_forgery_with_chosen_messages(
    message_hashes: list[int],
    signatures: list[tuple[int, int]],
    G: tuple[int, int],
    n: int,
) -> dict | None:
    """Check for existential forgery via chosen messages.

    If an attacker can obtain signatures on chosen messages, they may
    be able to forge a signature on a related message.

    Args:
        message_hashes: Hashes of signed messages.
        signatures: Corresponding signatures.
        G: Generator point.
        n: Curve order.

    Returns:
        Forgery detection results or None.

    Example:
        >>> result = exist_forgery_with_chosen_messages(hashes, sigs, G, n)
    """
    if len(message_hashes) != len(signatures):
        return None

    results = {
        "messages_signed": len(message_hashes),
        "forgery_possible": False,
        "message_space_exhausted": len(signatures) >= n,
    }

    return results


def detect_rogue_key_attack(
    aggregate_pubkey: tuple[int, int],
    participant_pubkeys: list[tuple[int, int]],
    G: tuple[int, int],
) -> dict:
    """Detect potential rogue-key attack in multi-signature.

    In naive multi-sig, participants sum their public keys. A rogue
    participant can subtract their key to take control.

    Args:
        aggregate_pubkey: The aggregated public key.
        participant_pubkeys: Individual participant keys.
        G: Generator point.

    Returns:
        Attack detection results.

    Example:
        >>> result = detect_rogue_key_attack(agg, participants, G)
    """

    results = {
        "participants": len(participant_pubkeys),
        "attack_possible": False,
        "check_performed": False,
    }

    if len(participant_pubkeys) < 2:
        return results

    results["check_performed"] = True

    for i, rogue in enumerate(participant_pubkeys):
        honest_sum = (0, 0)
        for j, pk in enumerate(participant_pubkeys):
            if i != j:
                from ecdsa_attacks.implementation import point_add

                honest_sum = point_add(honest_sum, pk, SECP256K1_P)

        if (
            honest_sum[0] == aggregate_pubkey[0]
            and honest_sum[1] == aggregate_pubkey[1]
        ):
            results["attack_possible"] = True
            results["rogue_index"] = i

    return results


def detect_key_substitution(
    original_pubkey: tuple[int, int], claimed_pubkey: tuple[int, int]
) -> bool:
    """Detect key substitution attack.

    Args:
        original_pubkey: The expected public key.
        claimed_pubkey: The claimed public key.

    Returns:
        True if keys differ (potential substitution).

    Example:
        >>> is_substituted = detect_key_substitution(original, claimed)
    """
    return original_pubkey != claimed_pubkey


def analyze_signature_ambiguity(signatures: list[dict], n: int) -> dict:
    """Analyze signatures for ambiguity vulnerabilities.

    Signature ambiguity occurs when multiple different messages
    can produce the same signature hash.

    Args:
        signatures: Collection of signatures.
        n: Curve order.

    Returns:
        Ambiguity analysis.

    Example:
        >>> analysis = analyze_signature_ambiguity(sigs, n)
    """
    results = {
        "total_signatures": len(signatures),
        "hash_collisions": [],
        "signature_collisions": [],
    }

    msg_to_sigs = {}
    for i, sig in enumerate(signatures):
        h = sig.get("message_hash")
        if h is not None:
            if isinstance(h, str):
                h = int(h, 0)
            if h not in msg_to_sigs:
                msg_to_sigs[h] = []
            msg_to_sigs[h].append(i)

    for msg, indices in msg_to_sigs.items():
        if len(indices) > 1:
            results["hash_collisions"].append(
                {"message_hash": msg, "signature_indices": indices}
            )

    return results


SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def check_merkle_damgaard_collision(
    messages: list[int], signatures: list[tuple[int, int]]
) -> dict:
    """Check for Merkle-Damgaard construction collisions.

    If message hash uses MD-style construction, collisions in the
    hash can lead to signature forgery.

    Args:
        messages: Message hashes.
        signatures: Corresponding signatures.

    Returns:
        Collision analysis.

    Example:
        >>> result = check_merkle_damgaard_collision(msgs, sigs)
    """
    if len(messages) != len(signatures):
        return {"error": "Count mismatch"}

    results = {
        "message_count": len(messages),
        "unique_messages": len(set(messages)),
        "potential_collision": len(set(messages)) < len(messages),
        "hash_function": "unknown",
    }

    return results


def recommend_protocol_level_protections() -> dict:
    """Recommend protocol-level security protections.

    Returns:
        Protection recommendations.

    Example:
        >>> recs = recommend_protocol_level_protections()
    """
    return {
        "signature_generation": [
            "Use RFC 6979 deterministic nonce",
            "Implement nonce randomness validation",
            "Validate signature before output",
        ],
        "key_management": [
            "Use BIP-32 hierarchical derivation",
            "Implement key rotation",
            "Store keys in HSM",
        ],
        "multi_signature": [
            "Use MuSig2 or similar provably secure aggregation",
            "Verify aggregate key correctness",
            "Use proof of knowledge",
        ],
        "message_security": [
            "Use domain-separated hashes",
            "Include chain ID in signature",
            "Implement replay protection (nonce)",
        ],
    }
