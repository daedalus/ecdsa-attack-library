try:
    from gmpy2 import invert, mpz

    GMPY2_AVAILABLE = True
except ImportError:
    GMPY2_AVAILABLE = False


def _to_mpz(x: int) -> "mpz":
    if GMPY2_AVAILABLE:
        return mpz(x)
    return x


def recover_k_from_reuse(r: int, s1: int, s2: int, h1: int, h2: int, n: int) -> int:
    """Recover the nonce k from two signatures that share the same nonce.

    Given two signatures (r, s1) and (r, s2) from the same private key using
    the same nonce k but different messages, recover k.

    Args:
        r: The r value from both signatures (should be identical).
        s1: The s value from the first signature.
        s2: The s value from the second signature.
        h1: The hash of the first message (as integer).
        h2: The hash of the second message (as integer).
        n: The order of the curve.

    Returns:
        The recovered nonce k.

    Raises:
        ValueError: If s1 == s2 (identical signatures) or if h1 == h2
            (same message would cause division by zero).

    Example:
        >>> k = recover_k_from_reuse(r, s1, s2, h1, h2, n)
        >>> # k is the recovered nonce
    """
    if s1 == s2:
        raise ValueError("Identical signatures - cannot recover k")

    if h1 == h2:
        raise ValueError("Same message hash - cannot recover k (division by zero)")

    ds = (s1 - s2) % n
    dh = (h1 - h2) % n

    ds_mpz = _to_mpz(ds)
    dh_mpz = _to_mpz(dh)
    n_mpz = _to_mpz(n)

    if GMPY2_AVAILABLE:
        inv_ds = int(invert(ds_mpz, n_mpz))
        k = (dh_mpz * inv_ds) % n_mpz
    else:
        inv_ds = pow(ds, -1, n)
        k = (dh * inv_ds) % n

    return int(k)


def recover_private_key_from_nonce_reuse(r: int, s: int, k: int, h: int, n: int) -> int:
    """Recover the private key from a signature given the nonce k.

    From the ECDSA signing equation:
        s = k^(-1) * (h + r*d) mod n

    Rearranging:
        d = (s*k - h) * r^(-1) mod n

    Args:
        r: The r value of the signature.
        s: The s value of the signature.
        k: The nonce used in the signature.
        h: The hash of the message (as integer).
        n: The order of the curve.

    Returns:
        The recovered private key d.

    Example:
        >>> d = recover_private_key_from_nonce_reuse(r, s, k, h, n)
    """
    r_mpz = _to_mpz(r)
    s_mpz = _to_mpz(s)
    k_mpz = _to_mpz(k)
    h_mpz = _to_mpz(h)
    n_mpz = _to_mpz(n)

    if GMPY2_AVAILABLE:
        inv_r = int(invert(r_mpz, n_mpz))
        num = (s_mpz * k_mpz - h_mpz) % n_mpz
        d = (num * inv_r) % n_mpz
    else:
        inv_r = pow(r, -1, n)
        num = (s * k - h) % n
        d = (num * inv_r) % n

    return int(d)


def recover_private_key_from_two_signatures(
    r: int, s1: int, s2: int, h1: int, h2: int, n: int
) -> tuple[int, int]:
    """Recover both the nonce k and the private key from two signatures.

    This combines recover_k_from_reuse and recover_private_key_from_nonce_reuse
    to fully compromise a private key when nonce reuse is detected.

    Args:
        r: The r value from both signatures (should be identical).
        s1: The s value from the first signature.
        s2: The s value from the second signature.
        h1: The hash of the first message (as integer).
        h2: The hash of the second message (as integer).
        n: The order of the curve.

    Returns:
        Tuple of (k, d) where k is the nonce and d is the private key.

    Raises:
        ValueError: If the signatures cannot be used for recovery.

    Example:
        >>> k, d = recover_private_key_from_two_signatures(r, s1, s2, h1, h2, n)
    """
    k = recover_k_from_reuse(r, s1, s2, h1, h2, n)
    d = recover_private_key_from_nonce_reuse(r, s1, k, h1, n)
    return int(k), int(d)


def detect_nonce_reuse(signatures: list[dict]) -> list[tuple[int, int]]:
    """Detect nonce reuse in a collection of signatures.

    Args:
        signatures: List of signature dicts with 'r', 's', 'message_hash' keys.

    Returns:
        List of tuples (i, j) indicating signatures at indices i and j
        share the same nonce (have the same r value).

    Example:
        >>> duplicates = detect_nonce_reuse(signatures)
        >>> # Returns [(0, 3), (2, 5)] if signatures[0] and signatures[3] share nonce
    """
    r_to_indices: dict = {}

    for idx, sig in enumerate(signatures):
        r = sig.get("r")
        if r is None:
            continue
        r = r if isinstance(r, int) else int(r, 0) if isinstance(r, str) else r
        if r not in r_to_indices:
            r_to_indices[r] = []
        r_to_indices[r].append(idx)

    duplicates = []
    for r, indices in r_to_indices.items():
        if len(indices) > 1:
            for i in range(len(indices)):
                for j in range(i + 1, len(indices)):
                    duplicates.append((indices[i], indices[j]))

    return duplicates


def validate_signature_components(r: int, s: int, n: int) -> bool:
    """Validate that r and s are valid ECDSA components.

    Args:
        r: The r component of the signature.
        s: The s component of the signature.
        n: The order of the curve.

    Returns:
        True if both r and s are in the valid range [1, n-1].

    Example:
        >>> valid = validate_signature_components(r, s, n)
    """
    return 1 <= r < n and 1 <= s < n
