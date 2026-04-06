import pytest

from ecdsa_attacks.curves import Secp256k1
from ecdsa_attacks.lattice import (
    HiddenNumberProblem,
    build_hnp_lattice,
    check_lattice_attack_feasibility,
)


class TestHiddenNumberProblem:
    """Tests for HNP solver."""

    def test_init(self):
        """Test HNP initialization."""
        n = Secp256k1.N
        hnp = HiddenNumberProblem(n, n, known_bits=8)
        assert hnp.n == n
        assert hnp.known_bits == 8

    def test_add_signature(self):
        """Test adding signatures to HNP."""
        n = Secp256k1.N
        hnp = HiddenNumberProblem(n, n, known_bits=8)

        hnp.add_signature(r=123, s=456, h=789, known_bits=8, known_msb=100)
        assert len(hnp.signatures) == 1

    def test_build_lattice_requires_min_signatures(self):
        """Building lattice requires at least 2 signatures."""
        n = Secp256k1.N
        hnp = HiddenNumberProblem(n, n, known_bits=8)

        with pytest.raises(ValueError, match="at least 2"):
            hnp.build_lattice()

    @pytest.mark.skipif(
        not hasattr(__import__("ecdsa_attacks.lattice"), "HNP_AVAILABLE")
        or not __import__("ecdsa_attacks.lattice").HNP_AVAILABLE,
        reason="fpylll not available",
    )
    def test_build_lattice_basic(self):
        """Test basic lattice construction."""
        n = Secp256k1.N
        hnp = HiddenNumberProblem(n, n, known_bits=16)

        hnp.add_signature(r=100, s=200, h=300, known_bits=16)
        hnp.add_signature(r=150, s=250, h=350, known_bits=16)

        lattice = hnp.build_lattice()
        assert lattice is not None

    def test_estimate_signatures_needed(self):
        """Test signature estimation."""
        n = Secp256k1.N
        hnp = HiddenNumberProblem(n, n, known_bits=8)

        needed = hnp.estimate_signatures_needed(8)
        assert needed == 70

        needed = hnp.estimate_signatures_needed(32)
        assert needed == 15


class TestCheckLatticeAttackFeasibility:
    """Tests for feasibility checking."""

    def test_feasible_attack(self):
        """Test with sufficient signatures."""
        result = check_lattice_attack_feasibility(num_signatures=150, bits_known=8)
        assert result["feasible"]
        assert result["confidence"] == "high"

    def test_infeasible_attack(self):
        """Test with insufficient signatures."""
        result = check_lattice_attack_feasibility(num_signatures=10, bits_known=8)
        assert not result["feasible"]
        assert result["confidence"] == "low"

    def test_medium_confidence(self):
        """Test with borderline signatures."""
        result = check_lattice_attack_feasibility(num_signatures=70, bits_known=8)
        assert result["feasible"]
        assert result["confidence"] == "medium"

    def test_high_bits_known(self):
        """Test with many bits known."""
        result = check_lattice_attack_feasibility(num_signatures=4, bits_known=128)
        assert result["feasible"]


class TestBuildHNPLattice:
    """Tests for build_hnp_lattice function."""

    def test_minimum_signatures(self):
        """Test with minimum 2 signatures."""
        n = Secp256k1.N
        sigs = [(100, 200, 300), (150, 250, 350)]

        lattice = build_hnp_lattice(sigs, known_bits=8, n=n)
        if lattice is None:
            pytest.skip("fpylll not available")
        assert lattice is not None

    def test_with_known_msbs(self):
        """Test with known MSB values."""
        n = Secp256k1.N
        sigs = [(100, 200, 300), (150, 250, 350)]
        msbs = [1000, 1500]

        lattice = build_hnp_lattice(sigs, known_bits=16, n=n, known_msbs=msbs)
        if lattice is None:
            pytest.skip("fpylll not available")
        assert lattice is not None
