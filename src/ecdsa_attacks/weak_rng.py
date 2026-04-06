import time

try:
    from gmpy2 import mpz

    GMPY2_AVAILABLE = True
except ImportError:
    GMPY2_AVAILABLE = False


def _to_mpz(x: int) -> "mpz":
    if GMPY2_AVAILABLE:
        return mpz(x)
    return x


def detect_duplicate_nonces(signatures: list[dict]) -> list[tuple[int, int]]:
    """Detect duplicate nonces in a collection of signatures.

    Nonce reuse is detected by finding signatures with identical r values
    (since r = k*G x-coordinate, identical r means identical k).

    Args:
        signatures: List of signature dicts with 'r' key.

    Returns:
        List of tuples (i, j) indicating duplicate nonces.

    Example:
        >>> sigs = [{"r": 123, "s": 456}, {"r": 123, "s": 789}]
        >>> dups = detect_duplicate_nonces(sigs)
        >>> # Returns [(0, 1)]
    """
    r_to_indices: dict = {}

    for idx, sig in enumerate(signatures):
        r = sig.get("r")
        if r is None:
            continue
        if isinstance(r, str):
            r = int(r, 0)
        r_to_indices.setdefault(r, []).append(idx)

    duplicates = []
    for r, indices in r_to_indices.items():
        if len(indices) > 1:
            for i in range(len(indices)):
                for j in range(i + 1, len(indices)):
                    duplicates.append((indices[i], indices[j]))

    return duplicates


def detect_time_seeded_nonce(
    r: int,
    R_x: int,
    G: tuple[int, int],
    n: int,
    time_range: tuple[int, int],
    hash_func: str = "sha256",
) -> list[dict]:
    """Detect potential time-seeded nonces by brute-forcing timestamp range.

    This attack applies when the nonce is generated from a timestamp or
    other low-entropy source.

    Args:
        r: The r value from the signature.
        R_x: The x-coordinate of R (should equal r mod n).
        G: The generator point (Gx, Gy).
        n: The curve order.
        time_range: Tuple of (start_time, end_time) as Unix timestamps.
        hash_func: Hash function used (default sha256).

    Returns:
        List of potential matches with timestamp and computed k.

    Warning:
        This is a brute-force approach. Performance degrades with large time ranges.
        Consider limiting search to reasonable ranges (< 1 year).

    Example:
        >>> matches = detect_time_seeded_nonce(r, R_x, G, n, (1609459200, 1640995200))
    """
    import random

    matches = []
    start_time, end_time = time_range

    if end_time - start_time > 365 * 24 * 3600:
        return [{"warning": "Time range exceeds 1 year, performance may be poor"}]

    for t in range(start_time, end_time, 3600):
        random.seed(t)
        k_candidate = random.randint(1, n - 1)

        if k_candidate % n == r:
            for second in range(t, min(t + 3600, end_time)):
                random.seed(second)
                k_full = random.randint(1, n - 1)
                if k_full % n == r:
                    matches.append(
                        {"timestamp": second, "k": k_full, "type": "time-seeded"}
                    )
                    break

    return matches


def recover_from_weak_rng(
    r: int,
    s: int,
    h: int,
    G: tuple[int, int],
    n: int,
    pubkey: tuple[int, int],
    entropy_sources: list[dict],
) -> int | None:
    """Attempt to recover private key from weak RNG nonces.

    Args:
        r: Signature r value.
        s: Signature s value.
        h: Message hash.
        G: Generator point (Gx, Gy).
        n: Curve order.
        pubkey: Public key point (Qx, Qy).
        entropy_sources: List of potential entropy sources to try.

    Returns:
        Recovered private key if successful, None otherwise.

    Example:
        >>> sources = [{"type": "timestamp", "range": (1609459200, 1640995200)}]
        >>> d = recover_from_weak_rng(r, s, h, G, n, pubkey, sources)
    """
    from ecdsa_attacks.nonce import recover_private_key_from_nonce_reuse

    for source in entropy_sources:
        if source.get("type") == "timestamp":
            time_range = source.get("range", (0, int(time.time())))
            matches = detect_time_seeded_nonce(r, r, G, n, time_range)
            for match in matches:
                if "k" in match:
                    try:
                        d = recover_private_key_from_nonce_reuse(r, s, match["k"], h, n)
                        return d
                    except:
                        continue

    return None


def analyze_nonce_distribution(signatures: list[dict], n: int) -> dict:
    """Analyze the distribution of nonces for weaknesses.

    Args:
        signatures: List of signatures with 'r' values.
        n: Curve order.

    Returns:
        Dictionary with statistical analysis of nonce distribution.

    Example:
        >>> analysis = analyze_nonce_distribution(sigs, n)
    """
    r_values = []
    for sig in signatures:
        r = sig.get("r")
        if r is not None:
            if isinstance(r, str):
                r = int(r, 0)
            r_values.append(r % n)

    if not r_values:
        return {"error": "No valid r values found"}

    unique_r = len(set(r_values))
    total = len(r_values)

    return {
        "total_signatures": total,
        "unique_r_values": unique_r,
        "duplicates": total - unique_r,
        "has_duplicates": total != unique_r,
        "entropy_bits": len(bin(max(r_values))) if r_values else 0,
    }


def detect_weak_nonce_patterns(signatures: list[dict], n: int) -> dict:
    """Detect patterns indicating weak nonces.

    Args:
        signatures: List of signatures.
        n: Curve order.

    Returns:
        Dictionary of detected vulnerabilities.

    Example:
        >>> patterns = detect_weak_nonce_patterns(sigs, n)
    """
    results = {
        "nonce_reuse": False,
        "low_entropy": False,
        "time_seeded_possible": False,
        "details": [],
    }

    duplicates = detect_duplicate_nonces(signatures)
    if duplicates:
        results["nonce_reuse"] = True
        results["details"].append(f"Found {len(duplicates)} nonce reuse pair(s)")

    dist_analysis = analyze_nonce_distribution(signatures, n)
    if dist_analysis.get("entropy_bits", 256) < 64:
        results["low_entropy"] = True
        results["details"].append(
            f"Low entropy detected: {dist_analysis.get('entropy_bits')} bits"
        )

    return results
