from __future__ import annotations

from functools import reduce
from math import gcd


def gcd_attack(signatures: list[dict], n: int) -> int | None:
    """GCD-based nonce analysis attack.

    When multiple nonces share a GCD with n-1, information about the private
    key can be leaked. This is related to the Hidden Number Problem.

    Args:
        signatures: List of signatures with r, s values.
        n: Curve order.

    Returns:
        Potential private key or None if attack fails.

    Example:
        >>> d = gcd_attack(sigs, n)
    """
    s_values = []
    for sig in signatures:
        s = sig.get("s")
        if s is not None:
            if isinstance(s, str):
                s = int(s, 0)
            s_values.append(s)

    if len(s_values) < 2:
        return None

    s_gcd = reduce(gcd, s_values[1:], s_values[0])

    if s_gcd > 1 and s_gcd < n:
        return s_gcd

    return None


def analyze_nonce_gcd(n: int, s_values: list[int]) -> dict:
    """Analyze GCD patterns in nonces.

    Args:
        n: Curve order.
        s_values: List of s components from signatures.

    Returns:
        Dictionary with GCD analysis results.

    Example:
        >>> analysis = analyze_nonce_gcd(n, [s1, s2, s3])
    """
    if len(s_values) < 2:
        return {"error": "Need at least 2 signatures"}

    results = {
        "pairwise_gcds": [],
        "common_gcd": None,
        "signatures_analyzed": len(s_values),
    }

    for i in range(len(s_values)):
        for j in range(i + 1, len(s_values)):
            g = gcd(s_values[i], s_values[j])
            if g > 1:
                results["pairwise_gcds"].append(
                    {
                        "indices": (i, j),
                        "gcd": g,
                        "is_trivial": g == s_values[i] or g == s_values[j],
                    }
                )

    all_gcds = [item["gcd"] for item in results["pairwise_gcds"]]
    if all_gcds:
        results["common_gcd"] = reduce(gcd, all_gcds)

    return results


def related_nonce_attack(sig1: dict, sig2: dict, n: int) -> dict | None:
    """Detect related nonce attack (k1 = k2 * c mod n).

    When two nonces are related by a known constant, the private key
    can be recovered even without full nonce reuse.

    Args:
        sig1: First signature.
        sig2: Second signature.
        n: Curve order.

    Returns:
        Attack result or None.

    Example:
        >>> result = related_nonce_attack(sig1, sig2, n)
    """
    r1 = sig1.get("r")
    s1 = sig1.get("s")
    h1 = sig1.get("message_hash")

    r2 = sig2.get("r")
    s2 = sig2.get("s")
    h2 = sig2.get("message_hash")

    if None in [r1, s1, h1, r2, s2, h2]:
        return None

    if isinstance(r1, str):
        r1 = int(r1, 0)
    if isinstance(s1, str):
        s1 = int(s1, 0)
    if isinstance(h1, str):
        h1 = int(h1, 0)
    if isinstance(r2, str):
        r2 = int(r2, 0)
    if isinstance(s2, str):
        s2 = int(s2, 0)
    if isinstance(h2, str):
        h2 = int(h2, 0)

    if r1 != r2:
        return None

    num = (s1 - s2) % n
    den = (h1 - h2) % n

    if den == 0:
        return None

    try:
        inv_den = pow(den, -1, n)
        k_ratio = (num * inv_den) % n

        if k_ratio > 1 and k_ratio < n - 1:
            return {
                "k_ratio": k_ratio,
                "type": "related_nonce",
                "requires_known_relation": True,
            }
    except ValueError:
        pass

    return None


def batch_gcd_attack(signatures: list[dict], n: int) -> dict:
    """Batch GCD attack on multiple signatures.

    The batch GCD attack works when nonces have some structure that
    causes their s values to share common factors.

    Args:
        signatures: List of signatures.
        n: Curve order.

    Returns:
        Dictionary with attack results.

    Example:
        >>> results = batch_gcd_attack(sigs, n)
    """
    s_values = []
    valid_indices = []

    for i, sig in enumerate(signatures):
        s = sig.get("s")
        if s is not None:
            if isinstance(s, str):
                s = int(s, 0)
            s_values.append(s)
            valid_indices.append(i)

    if len(s_values) < 4:
        return {"error": "Need at least 4 signatures for batch GCD"}

    results = {
        "signatures_processed": len(s_values),
        "factor_candidates": [],
        "analysis": analyze_nonce_gcd(n, s_values),
    }

    return results


def small_subgroup_attack(
    point: tuple[int, int], p: int, n: int, small_primes: list[int]
) -> dict | None:
    """Detect small subgroup confinement attack.

    If a point lies on a small-order subgroup, multiplying by the
    subgroup order returns the identity, leaking information.

    Args:
        point: Point to test (x, y).
        p: Field prime.
        n: Curve order.
        small_primes: List of small primes to test.

    Returns:
        Attack result or None.

    Example:
        >>> result = small_subgroup_attack(point, p, n, [2, 3, 5, 7])
    """
    if point is None:
        return None

    for prime in small_primes:
        if n % prime == 0:
            order = n // prime
            from ecdsa_attacks.implementation import scalar_mul

            result = scalar_mul(order, point, p)

            if result is None:
                return {
                    "type": "small_subgroup_confined",
                    "subgroup_order": order,
                    "prime": prime,
                }

    return None


def pollard_rho_attack(
    G: tuple[int, int], Q: tuple[int, int], n: int, p: int, iterations: int = 10000
) -> int | None:
    """Pollard's rho algorithm for ECDLP.

    This is a generic attack on elliptic curve discrete log problem.
    Not efficient for secp256k1 (2^128 operations), but useful for
    smaller curves or educational purposes.

    Args:
        G: Generator point.
        Q: Public key point.
        n: Curve order.
        p: Field prime.
        iterations: Maximum iterations.

    Returns:
        Private key if found, None otherwise.

    Warning:
        Only practical for very small curves.
    """
    from ecdsa_attacks.implementation import point_add, scalar_mul

    def f(x: tuple[int, int], a: int, b: int) -> tuple[tuple[int, int], int, int]:
        if x[0] % 3 == 0:
            return (scalar_mul(2, x, p), (a * 2) % n, (b * 2) % n)
        elif x[0] % 3 == 1:
            return (point_add(x, Q, p), (a + 1) % n, b)
        else:
            return (point_add(x, G, p), a, (b + 1) % n)

    x = G
    a, b = 0, 0
    X = G
    A, B = 0, 0

    for i in range(iterations):
        x, a, b = f(x, a, b)
        X, A, B = f(*f(X, A, B))

        if x == X:
            if x[0] == 0:
                continue

            diff = (B - b) % n
            if diff == 0:
                continue

            try:
                d = ((A - a) * pow(diff, -1, n)) % n
                return d
            except ValueError:
                continue

    return None
