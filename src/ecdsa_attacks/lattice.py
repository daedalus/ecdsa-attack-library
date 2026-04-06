from __future__ import annotations

from dataclasses import dataclass
from typing import Any

try:
    from gmpy2 import invert, mpz

    GMPY2_AVAILABLE = True
except ImportError:
    GMPY2_AVAILABLE = False


def _to_mpz(x: int) -> mpz:
    if GMPY2_AVAILABLE:
        return mpz(x)
    return x


HNP_AVAILABLE = False
try:
    from fpylll import BKZ, LLL, IntegerMatrix

    HNP_AVAILABLE = True
except ImportError:
    IntegerMatrix = None
    LLL = None
    BKZ = None


@dataclass
class SignatureData:
    """Container for signature data used in HNP attacks."""

    r: int
    s: int
    h: int
    known_bits: int
    known_msb: int | None = None


class HiddenNumberProblem:
    """Hidden Number Problem solver for ECDSA lattice attacks.

    The Hidden Number Problem (HNP) arises when partial information about
    the nonce k is known (e.g., the t lowest bits are zero). Given enough
    signatures with such biased nonces, the private key can be recovered
    via lattice reduction (LLL/BKZ).

    Reference: Boneh & Venkatesan "Hardness of Computing the Most
    Significant Bits of Private Keys in Diffie-Hellman and Related
    Schemes" (1996)
    """

    def __init__(self, n: int, curve_order: int, known_bits: int = 0):
        """Initialize HNP solver.

        Args:
            n: The order of the elliptic curve group.
            curve_order: Same as n (kept for clarity).
            known_bits: Number of known bits of each nonce (MSB).
        """
        self.n = n
        self.curve_order = curve_order
        self.known_bits = known_bits
        self.signatures: list[SignatureData] = []

    def add_signature(
        self, r: int, s: int, h: int, known_bits: int, known_msb: int | None = None
    ) -> None:
        """Add a signature to the HNP instance.

        Args:
            r: The r value of the signature.
            s: The s value of the signature.
            h: The hash of the message (as integer).
            known_bits: Number of known MSB bits of the nonce k.
            known_msb: If known_bits > 0, the known MSB portion of k.
        """
        sig = SignatureData(r=r, s=s, h=h, known_bits=known_bits, known_msb=known_msb)
        self.signatures.append(sig)

    def build_lattice(self) -> Any | None:
        """Build the HNP lattice matrix.

        The lattice is constructed such that short vectors correspond to
        candidates for the private key d.

        Returns:
            The lattice matrix, or None if fpylll is not available.

        Example:
            >>> from ecdsa_attacks.lattice import HiddenNumberProblem
            >>> hnp = HiddenNumberProblem(n, n)
            >>> hnp.add_signature(r1, s1, h1, known_bits=8, known_msb=k1_msb)
            >>> hnp.add_signature(r2, s2, h2, known_bits=8, known_msb=k2_msb)
            >>> lattice = hnp.build_lattice()
            >>> # Use LLL or BKZ to reduce the lattice
        """
        m = len(self.signatures)
        if m < 2:
            raise ValueError("Need at least 2 signatures for HNP")

        if not HNP_AVAILABLE:
            return None

        B = 1 << (256 - self.known_bits) if self.known_bits > 0 else 1
        dim = m + 2

        mat = IntegerMatrix(dim, dim)

        for i, sig in enumerate(self.signatures):
            inv_s = int(invert(_to_mpz(sig.s), _to_mpz(self.n)))
            t_i = (inv_s * sig.h) % self.n
            a_i = (inv_s * sig.r) % self.n

            mat[i, i] = int(self.n)

            if sig.known_msb is not None:
                mat[m, i] = int(a_i)
                mat[m + 1, i] = int(sig.known_msb)
            else:
                mat[m, i] = int(a_i)
                mat[m + 1, i] = int(t_i)

        if self.known_bits > 0:
            mat[m, m] = B
        else:
            mat[m, m] = 1

        mat[m + 1, m + 1] = 1

        return mat

    def solve(self, method: str = "LLL") -> int | None:
        """Attempt to solve for the private key.

        Args:
            method: Lattice reduction method - "LLL" or "BKZ".

        Returns:
            The recovered private key, or None if not found/fpylll unavailable.

        Note:
            This is a simplified solver. Real attacks may require careful
            tuning of the lattice reduction parameters.
        """
        if not HNP_AVAILABLE:
            return None

        lattice = self.build_lattice()
        if lattice is None:
            return None

        if method == "LLL":
            LLL.reduction(lattice)
        elif method == "BKZ":
            BKZ.reduction(lattice, BKZ.Param(20))

        m = len(self.signatures)
        for row in range(lattice.nrows):
            candidate_d = lattice[row, m]
            if candidate_d != 0 and abs(candidate_d) < self.n:
                return int(candidate_d)

        return None

    def estimate_signatures_needed(self, bits_known: int) -> int:
        """Estimate signatures needed to recover private key.

        Args:
            bits_known: Number of known bits per nonce.

        Returns:
            Estimated number of signatures needed.

        Example:
            >>> needed = hnp.estimate_signatures_needed(8)
            >>> # Returns ~70 for 8 known bits
        """
        if bits_known >= 128:
            return 4
        elif bits_known >= 32:
            return 15
        elif bits_known >= 16:
            return 30
        elif bits_known >= 8:
            return 70
        elif bits_known >= 4:
            return 200
        else:
            return 500


def build_hnp_lattice(
    signatures: list[tuple[int, int, int]],
    known_bits: int,
    n: int,
    known_msbs: list[int] | None = None,
) -> any | None:
    """Build HNP lattice from a list of signatures.

    Args:
        signatures: List of (r, s, h) tuples.
        known_bits: Number of known MSB bits per nonce.
        n: Curve order.
        known_msbs: Optional list of known MSB values for each signature.

    Returns:
        The lattice matrix, or None if fpylll unavailable.

    Example:
        >>> sigs = [(r1, s1, h1), (r2, s2, h2), (r3, s3, h3)]
        >>> lattice = build_hnp_lattice(sigs, known_bits=8, n=n)
    """
    hnp = HiddenNumberProblem(n, n, known_bits)

    known_list = known_msbs if known_msbs else [None] * len(signatures)

    for (r, s, h), known_msb in zip(signatures, known_list):
        hnp.add_signature(r, s, h, known_bits, known_msb)

    return hnp.build_lattice()


def check_lattice_attack_feasibility(
    num_signatures: int, bits_known: int
) -> dict[str, any]:
    """Check if a lattice attack is feasible given available information.

    Args:
        num_signatures: Number of signatures available.
        bits_known: Number of known bits per nonce.

    Returns:
        Dictionary with feasibility assessment.

    Example:
        >>> result = check_lattice_attack_feasibility(50, 8)
        >>> # result['feasible'] = True if attack is possible
    """
    hnp = HiddenNumberProblem(0, 0, bits_known)
    needed = hnp.estimate_signatures_needed(bits_known)

    return {
        "feasible": num_signatures >= needed,
        "signatures_available": num_signatures,
        "signatures_needed": needed,
        "bits_known": bits_known,
        "confidence": "high"
        if num_signatures >= needed * 2
        else "medium"
        if num_signatures >= needed
        else "low",
    }
