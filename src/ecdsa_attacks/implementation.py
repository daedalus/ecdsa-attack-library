try:
    from gmpy2 import is_square, is_strong_probab_prime, mpz

    GMPY2_AVAILABLE = True
except ImportError:
    GMPY2_AVAILABLE = False


def _to_mpz(x: int) -> "mpz":
    if GMPY2_AVAILABLE:
        return mpz(x)
    return x


SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_A = 0
SECP256K1_B = 7
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def check_invalid_curve(
    point_x: int, point_y: int, p: int, a: int, b: int, n: int, Gx: int, Gy: int
) -> bool:
    """Check if a point lies on the intended curve.

    This detects invalid curve attacks where an attacker supplies a point
    on a weak twist curve rather than the actual curve.

    Args:
        point_x: The x-coordinate of the point.
        point_y: The y-coordinate of the point.
        p: The prime of the field.
        a: The 'a' coefficient of the curve.
        b: The 'b' coefficient of the curve.
        n: The order of the curve.
        Gx, Gy: The generator point coordinates.

    Returns:
        True if point is NOT on the curve (potential invalid curve attack).

    Example:
        >>> on_twist = check_invalid_curve(px, py, p, a, b, n, Gx, Gy)
    """
    if point_x == 0 and point_y == 0:
        return True

    lhs = (point_y * point_y) % p
    rhs = (point_x * point_x * point_x + a * point_x + b) % p

    return lhs != rhs


def check_signature_validity(r: int, s: int, n: int) -> bool:
    """Check basic ECDSA signature validity.

    Args:
        r: The r component.
        s: The s component.
        n: The curve order.

    Returns:
        True if signature passes basic validity checks.

    Example:
        >>> valid = check_signature_validity(r, s, n)
    """
    if r < 1 or r >= n:
        return False
    if s < 1 or s >= n:
        return False
    return True


def check_malleability(s: int, n: int) -> bool:
    """Check if a signature is malleable (non-canonical).

    In ECDSA, both (r, s) and (r, n-s) are valid signatures.
    This is called signature malleability.

    Args:
        s: The s component of the signature.
        n: The curve order.

    Returns:
        True if signature is malleable (s > n/2).

    Example:
        >>> is_malleable = check_malleability(s, n)
    """
    return s > n // 2


def normalize_signature(s: int, n: int) -> int:
    """Normalize signature to low-S form (BIP-62).

    Args:
        s: The s component.
        n: The curve order.

    Returns:
        The normalized s value (s <= n/2).

    Example:
        >>> s_normalized = normalize_signature(s, n)
    """
    if s > n // 2:
        return n - s
    return s


def verify_signature(
    pubkey: tuple[int, int], r: int, s: int, h: int, G: tuple[int, int], n: int, p: int
) -> bool:
    """Verify an ECDSA signature.

    Args:
        pubkey: Public key point (Qx, Qy).
        r: Signature r component.
        s: Signature s component.
        h: Message hash as integer.
        G: Generator point (Gx, Gy).
        n: Curve order.
        p: Field prime.

    Returns:
        True if signature is valid.

    Example:
        >>> valid = verify_signature(pubkey, r, s, h, G, n, p)
    """
    if not check_signature_validity(r, s, n):
        return False

    w = pow(s, -1, n)
    u1 = (h * w) % n
    u2 = (r * w) % n

    P1 = scalar_mul(u1, G, p)
    P2 = scalar_mul(u2, pubkey, p)

    if P1 is None or P2 is None:
        return False

    X = point_add(P1, P2, p)
    if X is None:
        return False

    return (X[0] % n) == r


def scalar_mul(k: int, point: tuple[int, int], p: int) -> tuple[int, int] | None:
    """Scalar multiplication using double-and-add.

    Args:
        k: Scalar value.
        point: Point (x, y) to multiply.
        p: Field prime.

    Returns:
        Resulting point or None (point at infinity).
    """
    if k == 0:
        return None

    result = None
    addend = point

    while k:
        if k & 1:
            result = point_add(result, addend, p)
        addend = point_double(addend, p)
        k >>= 1

    return result


def point_double(point: tuple[int, int], p: int) -> tuple[int, int] | None:
    """Point doubling in affine coordinates.

    Args:
        point: Point (x, y) to double.
        p: Field prime.

    Returns:
        Resulting point or None if point is identity.
    """
    if point is None:
        return None

    x, y = point
    if y == 0:
        return None

    lam = (3 * x * x) * pow(2 * y, -1, p) % p
    x3 = (lam * lam - 2 * x) % p
    y3 = (lam * (x - x3) - y) % p

    return (x3, y3)


def point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None, p: int
) -> tuple[int, int] | None:
    """Point addition in affine coordinates.

    Args:
        p1: First point (can be None for identity).
        p2: Second point (can be None for identity).
        p: Field prime.

    Returns:
        Resulting point or None.
    """
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2:
        if y1 == y2:
            return point_double(p1, p)
        return None

    lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p

    return (x3, y3)


def detect_raw_message_signing(
    signatures: list[dict], pubkey: tuple[int, int], G: tuple[int, int], n: int, p: int
) -> list[dict]:
    """Detect missing hash vulnerability (raw message signing).

    If an implementation signs the raw message instead of H(message),
    existential forgeries are possible using the homomorphic property:

        s' = r * v^(-1)  mod n
        m' = r * u * v^(-1) mod n

    where u, v are chosen arbitrarily.

    Args:
        signatures: List of signatures to check.
        pubkey: Public key (Qx, Qy).
        G: Generator point.
        n: Curve order.
        p: Field prime.

    Returns:
        List of potential vulnerabilities found.

    Example:
        >>> vulns = detect_raw_message_signing(sigs, pubkey, G, n, p)
    """
    vulnerabilities = []

    for i, sig in enumerate(signatures):
        r = sig.get("r")
        s = sig.get("s")
        h = sig.get("message_hash")

        if r is None or s is None:
            continue

        if isinstance(r, str):
            r = int(r, 0)
        if isinstance(s, str):
            s = int(s, 0)

        if h is not None and isinstance(h, str):
            h = int(h, 0)

        if h is None:
            vulnerabilities.append(
                {
                    "signature_index": i,
                    "type": "missing_message_hash",
                    "severity": "high",
                }
            )
            continue

        valid = verify_signature(pubkey, r, s, h, G, n, p)
        if not valid:
            vulnerabilities.append(
                {
                    "signature_index": i,
                    "type": "invalid_signature",
                    "severity": "medium",
                }
            )

    return vulnerabilities


def check_subgroup_membership(
    point: tuple[int, int], n: int, p: int, G: tuple[int, int]
) -> bool:
    """Check if a point is in the correct subgroup.

    This ensures the point has order n (for curves with cofactor > 1).

    Args:
        point: Point to check (x, y).
        n: Expected order.
        p: Field prime.
        G: Generator point.

    Returns:
        True if point is in correct subgroup.

    Example:
        >>> in_subgroup = check_subgroup_membership(point, n, p, G)
    """
    if point is None:
        return False

    result = scalar_mul(n, point, p)
    return result is None


def analyze_implementation_vulnerabilities(
    signatures: list[dict], pubkey: tuple[int, int], G: tuple[int, int], n: int, p: int
) -> dict:
    """Comprehensive implementation vulnerability analysis.

    Args:
        signatures: List of signatures to analyze.
        pubkey: Public key.
        G: Generator point.
        n: Curve order.
        p: Field prime.

    Returns:
        Dictionary of all detected vulnerabilities.

    Example:
        >>> results = analyze_implementation_vulnerabilities(sigs, pubkey, G, n, p)
    """
    results = {
        "verified_valid": 0,
        "verified_invalid": 0,
        "malleable_signatures": [],
        "invalid_signatures": [],
        "raw_message_signing": [],
        "warnings": [],
    }

    for i, sig in enumerate(signatures):
        r = sig.get("r")
        s = sig.get("s")

        if r is None or s is None:
            continue

        if isinstance(r, str):
            r = int(r, 0)
        if isinstance(s, str):
            s = int(s, 0)

        if not check_signature_validity(r, s, n):
            results["invalid_signatures"].append(i)
            results["verified_invalid"] += 1
            continue

        h = sig.get("message_hash")
        if h is not None:
            if isinstance(h, str):
                h = int(h, 0)
            valid = verify_signature(pubkey, r, s, h, G, n, p)
            if valid:
                results["verified_valid"] += 1
            else:
                results["verified_invalid"] += 1

        if check_malleability(s, n):
            results["malleable_signatures"].append(i)

    raw_sig_vulns = detect_raw_message_signing(signatures, pubkey, G, n, p)
    results["raw_message_signing"] = raw_sig_vulns

    if results["malleable_signatures"]:
        results["warnings"].append(
            f"Found {len(results['malleable_signatures'])} malleable signatures"
        )

    return results
