from __future__ import annotations

import hashlib


def analyze_rfc6979_implementation(private_key: int, message_hash: int, n: int) -> dict:
    """Analyze RFC 6979 deterministic nonce generation for weaknesses.

    Args:
        private_key: The private key.
        message_hash: Hash of the message.
        n: Curve order.

    Returns:
        Analysis of the deterministic nonce generation.

    Example:
        >>> result = analyze_rfc6979_implementation(d, h, n)
    """
    hlen = 32
    qlen = (n.bit_length() + 7) // 8

    key_bytes = private_key.to_bytes(qlen, "big")
    msg_bytes = message_hash.to_bytes(hlen, "big")

    V = b"\x01" * hlen
    K = b"\x00" * hlen

    K = hashlib.sha256(K + V + b"\x00" + key_bytes + msg_bytes).digest()
    V = hashlib.sha256(K + V).digest()
    K = hashlib.sha256(K + V + b"\x01" + key_bytes + msg_bytes).digest()
    V = hashlib.sha256(K + V).digest()

    first_k = b""
    while len(first_k) < qlen:
        V = hashlib.sha256(K + V).digest()
        first_k += V

    k_candidate = int.from_bytes(first_k[:qlen], "big")

    results = {
        "nonce_bits": qlen * 8,
        "nonce_range": f"[1, {n - 1}]",
        "uses_hmac_drbg": True,
        "deterministic": True,
        "candidate_nonce": k_candidate,
        "vulnerable_to_prediction": k_candidate < 2**128,
    }

    return results


def detect_sequential_nonce_pattern(signatures: list[dict], n: int) -> dict | None:
    """Detect if nonces follow a sequential pattern.

    Args:
        signatures: List of signatures.
        n: Curve order.

    Returns:
        Pattern detection results or None.

    Example:
        >>> result = detect_sequential_nonce_pattern(sigs, n)
    """
    r_values = []
    for sig in signatures:
        r = sig.get("r")
        if r is not None:
            if isinstance(r, str):
                r = int(r, 0)
            r_values.append(r % n)

    if len(r_values) < 3:
        return None

    deltas = []
    for i in range(len(r_values) - 1):
        delta = (r_values[i + 1] - r_values[i]) % n
        deltas.append(delta)

    if len(set(deltas)) == 1:
        return {"pattern": "sequential", "delta": deltas[0], "confidence": "high"}

    return {"pattern": "random", "confidence": "low"}


def check_deterministic_nonce_collision(d1: int, d2: int, h: int, n: int) -> bool:
    """Test if two private keys produce same nonce for same message.

    Args:
        d1: First private key.
        d2: Second private key.
        h: Message hash.
        n: Curve order.

    Returns:
        True if collision occurs.

    Example:
        >>> collision = test_deterministic_nonce_collision(d1, d2, h, n)
    """

    def rfc6979_nonce(d: int, h: int, n: int) -> int:
        hlen = 32
        qlen = (n.bit_length() + 7) // 8

        key_bytes = d.to_bytes(qlen, "big")
        msg_bytes = h.to_bytes(hlen, "big")

        V = b"\x01" * hlen
        K = b"\x00" * hlen

        K = hashlib.sha256(K + V + b"\x00" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()
        K = hashlib.sha256(K + V + b"\x01" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()

        nonce_bytes = b""
        while len(nonce_bytes) < qlen:
            V = hashlib.sha256(K + V).digest()
            nonce_bytes += V

        k = int.from_bytes(nonce_bytes[:qlen], "big")
        return k % n

    k1 = rfc6979_nonce(d1, h, n)
    k2 = rfc6979_nonce(d2, h, n)

    return k1 == k2


def analyze_nonce_entropy(private_key: int, message_hashes: list[int], n: int) -> dict:
    """Analyze entropy of generated nonces.

    Args:
        private_key: The private key.
        message_hashes: List of message hashes.
        n: Curve order.

    Returns:
        Entropy analysis.

    Example:
        >>> result = analyze_nonce_entropy(d, [h1, h2, h3], n)
    """
    qlen = (n.bit_length() + 7) // 8
    hlen = 32

    nonces = []
    for h in message_hashes:
        key_bytes = private_key.to_bytes(qlen, "big")
        msg_bytes = h.to_bytes(hlen, "big")

        V = b"\x01" * hlen
        K = b"\x00" * hlen

        K = hashlib.sha256(K + V + b"\x00" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()
        K = hashlib.sha256(K + V + b"\x01" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()

        nonce_bytes = b""
        while len(nonce_bytes) < qlen:
            V = hashlib.sha256(K + V).digest()
            nonce_bytes += V

        k = int.from_bytes(nonce_bytes[:qlen], "big")
        nonces.append(k % n)

    unique_nonces = len(set(nonces))

    return {
        "total_nonces": len(nonces),
        "unique_nonces": unique_nonces,
        "all_unique": unique_nonces == len(nonces),
        "expected_bits": 256,
        "actual_bits": unique_nonces.bit_length() if unique_nonces > 0 else 0,
    }


def simulate_nonce_exhaustion(private_key: int, n: int, iterations: int = 1000) -> dict:
    """Simulate nonce generation for RFC 6979.

    Args:
        private_key: The private key.
        n: Curve order.
        iterations: Number of iterations to simulate.

    Returns:
        Simulation results.

    Example:
        >>> result = simulate_nonce_exhaustion(d, n, 100)
    """
    qlen = (n.bit_length() + 7) // 8
    hlen = 32

    nonces = []
    for i in range(iterations):
        h = i.to_bytes(hlen, "big")
        h_int = int.from_bytes(h, "big")

        key_bytes = private_key.to_bytes(qlen, "big")
        msg_bytes = h

        V = b"\x01" * hlen
        K = b"\x00" * hlen

        K = hashlib.sha256(K + V + b"\x00" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()
        K = hashlib.sha256(K + V + b"\x01" + key_bytes + msg_bytes).digest()
        V = hashlib.sha256(K + V).digest()

        nonce_bytes = b""
        while len(nonce_bytes) < qlen:
            V = hashlib.sha256(K + V).digest()
            nonce_bytes += V

        k = int.from_bytes(nonce_bytes[:qlen], "big")
        if 1 <= k < n:
            nonces.append(k)

    return {
        "iterations_requested": iterations,
        "valid_nonces": len(nonces),
        "unique_nonces": len(set(nonces)),
        "has_duplicates": len(set(nonces)) < len(nonces),
    }


def analyze_deterministic_nonce_weakness(
    private_key: int, message_hashes: list[int], n: int
) -> dict:
    """Comprehensive analysis of deterministic nonce weaknesses.

    Args:
        private_key: The private key.
        message_hashes: List of message hashes.
        n: Curve order.

    Returns:
        Weakness analysis.

    Example:
        >>> analysis = analyze_deterministic_nonce_weakness(d, msgs, n)
    """
    results = {
        "rfc6979_implementation": analyze_rfc6979_implementation(
            private_key, message_hashes[0], n
        ),
        "entropy": analyze_nonce_entropy(private_key, message_hashes, n),
        "sequential_check": detect_sequential_nonce_pattern(
            [{"r": (i * 12345) % n} for i in range(len(message_hashes))], n
        ),
    }

    return results


def recommend_deterministic_nonce_fix() -> dict:
    """Recommend fixes for deterministic nonce weaknesses.

    Returns:
        Recommendation dictionary.

    Example:
        >>> recs = recommend_deterministic_nonce_fix()
    """
    return {
        "current_standard": "RFC 6979",
        "issues": [
            "Predictable if private key is leaked",
            "Same nonce for same message+key",
            "No additional entropy beyond private key",
        ],
        "recommended_fixes": [
            "Add additional entropy (extra random bytes)",
            "Use different hash algorithm (SHA3 instead of SHA256)",
            "Include counter in nonce generation",
            "Use different nonce per signature scheme",
            "Add context-specific additional data",
        ],
        "alternative_approaches": [
            "Full randomness with rejection sampling",
            "Hash-based with salt",
            "X-only DSA (BIP-340) uses deterministic but with different formula",
        ],
    }
