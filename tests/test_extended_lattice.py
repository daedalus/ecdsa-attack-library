import pytest
from ecdsa_attacks.extended_lattice import (
    hidden_number_problem_extended,
    estimate_hnp_complexity,
    hidden_number_with_known_lsb,
    modulus_based_lattice_attack,
    adaptive_lattice_attack,
    parallel_lattice_attack,
    sliding_window_lattice_attack,
    lattice_reduction_analysis,
    blind_lattice_attack,
    combined_lattice_attack,
    recommend_lattice_defenses,
)
from ecdsa_attacks.curves import Secp256k1


class TestExtendedLattice:
    """Tests for extended lattice attacks."""

    def test_hidden_number_problem_extended(self):
        """Test extended HNP."""
        sigs = [{"r": 100, "s": 200} for _ in range(10)]
        result = hidden_number_problem_extended(sigs, Secp256k1.N, 8)
        assert result["signatures_count"] == 10

    def test_estimate_hnp_complexity(self):
        """Test HNP complexity estimation."""
        assert estimate_hnp_complexity(128) == 4
        assert estimate_hnp_complexity(8) == 70
        assert estimate_hnp_complexity(2) == 500

    def test_hidden_number_with_known_lsb(self):
        """Test LSB-based HNP."""
        sigs = [{"r": 100, "s": 200}]
        result = hidden_number_with_known_lsb(sigs, Secp256k1.N, 8)
        assert result["bit_type"] == "LSB"

    def test_modulus_based_lattice_attack(self):
        """Test modulus-based attack."""
        sigs = [{"r": 100, "s": 200} for _ in range(10)]
        result = modulus_based_lattice_attack(sigs, Secp256k1.N, 256)
        assert result["attack_type"] == "modulus_based"

    def test_adaptive_lattice_attack(self):
        """Test adaptive lattice attack."""
        sigs = [{"r": i, "s": i * 2} for i in range(10)]
        result = adaptive_lattice_attack(sigs, Secp256k1.N, 2, 5)
        assert result["iterations"] == 5

    def test_parallel_lattice_attack(self):
        """Test parallel lattice attack."""
        sigs1 = [{"r": 100, "s": 200} for _ in range(5)]
        sigs2 = [{"r": 200, "s": 300} for _ in range(10)]
        result = parallel_lattice_attack([sigs1, sigs2], Secp256k1.N, [4, 8])
        assert result["set_count"] == 2

    def test_sliding_window_lattice_attack(self):
        """Test sliding window attack."""
        sigs = [{"r": i, "s": i} for i in range(20)]
        result = sliding_window_lattice_attack(sigs, Secp256k1.N, 10, 5)
        assert len(result["windows"]) > 0

    def test_lattice_reduction_analysis(self):
        """Test lattice reduction analysis."""
        result = lattice_reduction_analysis(100, 128)
        assert result["dimension"] == 100

    def test_blind_lattice_attack(self):
        """Test blind lattice attack."""
        sigs = [{"r": i, "s": i} for i in range(10)]
        result = blind_lattice_attack(sigs, Secp256k1.N, 0.95)
        assert result["attack_type"] == "blind_hnp"

    def test_combined_lattice_attack(self):
        """Test combined lattice attack."""
        sigs = [{"r": i, "s": i} for i in range(100)]
        info = {"timing": 4, "cache": 2}
        result = combined_lattice_attack(sigs, info, Secp256k1.N)
        assert "info_sources" in result

    def test_recommend_lattice_defenses(self):
        """Test lattice defense recommendations."""
        result = recommend_lattice_defenses()
        assert "nonce_generation" in result
