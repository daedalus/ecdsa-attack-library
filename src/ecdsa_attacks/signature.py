import base64


def parse_der_signature(sig_bytes: bytes) -> tuple[int, int]:
    """Parse DER-encoded ECDSA signature.

    DER format:
      0x30 [total_len] 0x02 [r_len] [r] 0x02 [s_len] [s]

    Args:
        sig_bytes: DER-encoded signature bytes.

    Returns:
        Tuple of (r, s) as integers.

    Raises:
        ValueError: If DER format is invalid.

    Example:
        >>> r, s = parse_der_signature(der_sig_bytes)
    """
    if len(sig_bytes) < 8:
        raise ValueError("Invalid DER signature: too short")

    if sig_bytes[0] != 0x30:
        raise ValueError("Invalid DER: expected sequence marker")

    total_len = sig_bytes[1]

    if 2 + total_len != len(sig_bytes):
        raise ValueError("Invalid DER: length mismatch")

    pos = 2
    if sig_bytes[pos] != 0x02:
        raise ValueError("Invalid DER: expected integer for r")

    pos += 1
    r_len = sig_bytes[pos]
    pos += 1

    r = int.from_bytes(sig_bytes[pos : pos + r_len], "big")
    pos += r_len

    if pos >= len(sig_bytes):
        raise ValueError("Invalid DER: missing s component")

    if sig_bytes[pos] != 0x02:
        raise ValueError("Invalid DER: expected integer for s")

    pos += 1
    s_len = sig_bytes[pos]
    pos += 1

    s = int.from_bytes(sig_bytes[pos : pos + s_len], "big")

    return (r, s)


def signature_to_der(r: int, s: int) -> bytes:
    """Encode ECDSA signature as DER.

    Args:
        r: r component of the signature.
        s: s component of the signature.

    Returns:
        DER-encoded signature bytes.

    Example:
        >>> der = signature_to_der(r, s)
    """

    def _encode_int(val: int) -> bytes:
        b = val.to_bytes((val.bit_length() + 8) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return bytes([0x02, len(b)]) + b

    r_der = _encode_int(r)
    s_der = _encode_int(s)

    total_len = len(r_der) + len(s_der)
    return bytes([0x30, total_len]) + r_der + s_der


def parse_composite_signature(sig_string: str) -> tuple[int, int]:
    """Parse signature from various string formats.

    Supports:
      - Hex: "r:s" or "r:s:" prefix
      - Base64: standard base64 encoding
      - Raw: "r<s" format

    Args:
        sig_string: Signature in string format.

    Returns:
        Tuple of (r, s).

    Raises:
        ValueError: If format is not recognized.

    Example:
        >>> r, s = parse_composite_signature("abcdef:123456")
    """
    sig_string = sig_string.strip()

    if ":" in sig_string:
        parts = sig_string.split(":")
        if len(parts) >= 2:
            r = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0], 16)
            s = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1], 16)
            return (r, s)

    if sig_string.startswith("0x"):
        parts = sig_string[2:].split("00")
        if len(parts) >= 2:
            r = int(parts[0], 16)
            s = int(parts[1], 16)
            return (r, s)

    try:
        decoded = base64.b64decode(sig_string)
        return parse_der_signature(decoded)
    except:
        pass

    raise ValueError(f"Unrecognized signature format: {sig_string[:20]}...")


def normalize_signature(r: int, s: int, n: int) -> tuple[int, int]:
    """Normalize signature to low-S canonical form (BIP-62).

    Both (r, s) and (r, n-s) are valid signatures. The low-S form
    ensures canonical representation.

    Args:
        r: r component.
        s: s component.
        n: Curve order.

    Returns:
        Tuple of (r, normalized_s).

    Example:
        >>> r, s_norm = normalize_signature(r, s, n)
    """
    if s > n // 2:
        s = n - s
    return (r, s)


def signature_to_base64(r: int, s: int) -> str:
    """Encode signature as base64.

    Args:
        r: r component.
        s: s component.

    Returns:
        Base64-encoded signature string.

    Example:
        >>> b64 = signature_to_base64(r, s)
    """
    der = signature_to_der(r, s)
    return base64.b64encode(der).decode("ascii")


def signature_from_base64(b64_string: str) -> tuple[int, int]:
    """Decode signature from base64.

    Args:
        b64_string: Base64-encoded signature.

    Returns:
        Tuple of (r, s).

    Example:
        >>> r, s = signature_from_base64("MEUCIQ...")
    """
    der = base64.b64decode(b64_string)
    return parse_der_signature(der)


def signature_to_hex(r: int, s: int, sep: str = ":") -> str:
    """Encode signature as hex string.

    Args:
        r: r component.
        s: s component.
        sep: Separator between r and s.

    Returns:
        Hex-encoded signature string.

    Example:
        >>> hex_sig = signature_to_hex(r, s)
    """
    return f"{r:064x}{sep}{s:064x}"


def signature_from_hex(hex_string: str, sep: str = ":") -> tuple[int, int]:
    """Decode signature from hex string.

    Args:
        hex_string: Hex-encoded signature.
        sep: Separator between r and s.

    Returns:
        Tuple of (r, s).

    Example:
        >>> r, s = signature_from_hex("abc...:def...")
    """
    hex_string = hex_string.strip()

    if sep and sep in hex_string:
        parts = hex_string.split(sep)
        r = int(parts[0], 16)
        s = int(parts[1], 16)
    else:
        if len(hex_string) == 128:
            r = int(hex_string[:64], 16)
            s = int(hex_string[64:], 16)
        else:
            raise ValueError("Invalid hex signature format")

    return (r, s)


def parse_signature(sig_input: any) -> tuple[int, int]:
    """Parse signature from multiple formats.

    Unified parser that handles:
      - Tuple (r, s)
      - Dict {"r": ..., "s": ...}
      - DER bytes
      - Hex string
      - Base64 string

    Args:
        sig_input: Signature in any supported format.

    Returns:
        Tuple of (r, s).

    Raises:
        ValueError: If format is not recognized.

    Example:
        >>> r, s = parse_signature(signature_data)
    """
    if isinstance(sig_input, tuple) and len(sig_input) == 2:
        return sig_input

    if isinstance(sig_input, dict):
        r = sig_input.get("r")
        s = sig_input.get("s")
        if r is not None and s is not None:
            if isinstance(r, str):
                if r.startswith("0x"):
                    r = int(r, 16)
                else:
                    try:
                        r = int(r, 16) if "a" <= r.lower() <= "f" else int(r)
                    except ValueError:
                        r = int(r)
            if isinstance(s, str):
                if s.startswith("0x"):
                    s = int(s, 16)
                else:
                    try:
                        s = int(s, 16) if "a" <= s.lower() <= "f" else int(s)
                    except ValueError:
                        s = int(s)
            return (int(r), int(s))

    if isinstance(sig_input, bytes):
        return parse_der_signature(sig_input)

    if isinstance(sig_input, str):
        if sig_input.startswith("M"):
            return signature_from_base64(sig_input)
        if len(sig_input) > 64:
            return parse_composite_signature(sig_input)

    raise ValueError(f"Cannot parse signature from type: {type(sig_input)}")
