from __future__ import annotations

from dataclasses import dataclass

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_A = 0
SECP256K1_B = 7
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass
class TwistCurve:
    """Represents a twist curve of secp256k1."""

    p: int
    a: int
    b: int
    order: int


def compute_secp256k1_twist() -> TwistCurve:
    """Compute the quadratic twist of secp256k1.

    The twist curve has equation y^2 = x^3 + 7 * d where d is a
    quadratic non-residue mod p.

    Returns:
        Twist curve parameters.
    """
    p = SECP256K1_P

    for d in range(1, 100):
        legendre = pow(d, (p - 1) // 2, p)
        if legendre == p - 1:
            twist_order = p + 1
            return TwistCurve(p=p, a=0, b=(7 * d) % p, order=twist_order)

    return TwistCurve(p=p, a=0, b=7, order=p + 1)


def is_point_on_twist(x: int, y: int, twist: TwistCurve) -> bool:
    """Check if point lies on twist curve.

    Args:
        x: x-coordinate.
        y: y-coordinate.
        twist: Twist curve parameters.

    Returns:
        True if point is on twist.
    """
    if x == 0 and y == 0:
        return True

    lhs = (y * y) % twist.p
    rhs = (x * x * x + twist.b) % twist.p

    return lhs == rhs


def find_point_on_twist(twist: TwistCurve, start_x: int = 1) -> tuple[int, int] | None:
    """Find a point on the twist curve.

    Args:
        twist: Twist curve parameters.
        start_x: Starting x value.

    Returns:
        Point (x, y) on twist or None.
    """
    for x in range(start_x, start_x + 1000):
        rhs = (x * x * x + twist.b) % twist.p
        y = pow(rhs, (twist.p + 1) // 4, twist.p)
        if (y * y) % twist.p == rhs:
            return (x, y)
        if (twist.p - y) * (twist.p - y) % twist.p == rhs:
            return (x, twist.p - y)

    return None


def invalid_curve_attack(
    provided_point: tuple[int, int],
    p: int,
    a: int,
    b: int,
    n: int,
    G: tuple[int, int],
    queries: int = 10,
) -> dict | None:
    """Invalid curve attack detection and exploitation.

    If an ECDH implementation doesn't validate that incoming points
    are on the correct curve, an attacker can use points on a weak
    twist curve to leak key bits via Chinese Remainder Theorem.

    Args:
        provided_point: Point provided by attacker.
        p: Field prime.
        a: Curve 'a' parameter.
        b: Curve 'b' parameter.
        n: Curve order.
        G: Generator point.
        queries: Number of queries to simulate.

    Returns:
        Attack results or None if not vulnerable.

    Example:
        >>> result = invalid_curve_attack(point, p, a, b, n, G)
    """
    twist = compute_secp256k1_twist()

    if not is_point_on_twist(provided_point[0], provided_point[1], twist):
        return None

    if n % twist.order == 0:
        return {
            "type": "invalid_curve_vulnerable",
            "twist_order": twist.order,
            "factorization": [],
            "leakage_per_query": twist.order,
            "queries_needed": n // twist.order,
        }

    factors = []
    order = twist.order
    for prime in [2, 3, 5, 7, 11, 13, 17, 19, 23]:
        while order % prime == 0:
            factors.append(prime)
            order //= prime

    if factors:
        return {
            "type": "invalid_curve_vulnerable",
            "twist_order": twist.order,
            "factors": factors,
            "leakage_per_query": factors[0] if factors else 1,
            "queries_needed": len(factors),
        }

    return None


def detect_twist_curve_point(point: tuple[int, int], p: int, b: int = 7) -> bool:
    """Detect if a point is on secp256k1 or its twist.

    Args:
        point: Point to check (x, y).
        p: Field prime.
        b: Curve b parameter.

    Returns:
        True if point is on twist (not on main curve).
    """
    x, y = point
    if x == 0 and y == 0:
        return True

    main_lhs = (y * y) % p
    main_rhs = (x * x * x + b) % p

    if main_lhs == main_rhs:
        return False

    for d in range(1, 100):
        legendre = pow(d, (p - 1) // 2, p)
        if legendre == p - 1:
            twist_rhs = (x * x * x + b * d) % p
            if (y * y) % p == twist_rhs:
                return True
            break

    return False


def analyze_point_subgroup(
    point: tuple[int, int], n: int, p: int, G: tuple[int, int]
) -> dict:
    """Analyze the subgroup order of a point.

    Args:
        point: Point to analyze.
        n: Curve order.
        p: Field prime.
        G: Generator point.

    Returns:
        Subgroup analysis results.

    Example:
        >>> analysis = analyze_point_subgroup(point, n, p, G)
    """
    if point is None:
        return {"error": "Invalid point"}

    from ecdsa_attacks.implementation import scalar_mul

    for order in [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]:
        if n % order == 0:
            result = scalar_mul(n // order, point, p)
            if result is None:
                return {
                    "subgroup_order": order,
                    "is_proper_subgroup": order < n,
                    "type": "small_subgroup",
                }

    result = scalar_mul(n, point, p)
    if result is None:
        return {"subgroup_order": n, "is_proper_subgroup": False, "type": "full_order"}

    return {
        "subgroup_order": "unknown",
        "is_proper_subgroup": False,
        "type": "non_divisible",
    }


def check_twist_vulnerability(pubkey: tuple[int, int], p: int, n: int) -> dict:
    """Check if public key is vulnerable to twist attacks.

    Args:
        pubkey: Public key point.
        p: Field prime.
        n: Curve order.

    Returns:
        Vulnerability assessment.

    Example:
        >>> vuln = test_twist_vulnerability(pubkey, p, n)
    """
    if pubkey is None:
        return {"vulnerable": False, "reason": "Invalid public key"}

    is_twist = detect_twist_curve_point(pubkey, p)

    return {
        "vulnerable": is_twist,
        "on_twist": is_twist,
        "recommendation": "Validate points are on correct curve"
        if is_twist
        else "No issue detected",
    }


def extract_key_from_twist_queries(
    query_results: list[tuple[int, int]], n: int
) -> int | None:
    """Reconstruct private key from CRT-based twist queries.

    Args:
        query_results: List of (r_i, s_i) from different twist points.
        n: Curve order.

    Returns:
        Recovered private key or None.

    Example:
        >>> d = extract_key_from_twist_queries(results, n)
    """
    if len(query_results) < 2:
        return None

    remainders = []
    moduli = []

    for r, s in query_results:
        if r == 0 or s == 0:
            continue
        remainders.append(r)
        moduli.append(s)

    if len(remainders) < 2:
        return None

    try:
        result = 0
        mod_product = 1

        for m in moduli:
            mod_product *= m

        for i, (rem, mod) in enumerate(zip(remainders, moduli)):
            Mi = mod_product // mod
            inv_Mi = pow(Mi, -1, mod)
            result = (result + rem * Mi * inv_Mi) % mod_product

        return result % mod_product
    except ValueError:
        return None
