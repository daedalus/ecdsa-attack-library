import pytest
from ecdsa_attacks.deterministic_k import (
    analyze_rfc6979_implementation,
    detect_sequential_nonce_pattern,
    check_deterministic_nonce_collision,
    analyze_nonce_entropy,
    simulate_nonce_exhaustion,
    analyze_deterministic_nonce_weakness,
    recommend_deterministic_nonce_fix,
)
from ecdsa_attacks.curves import Secp256k1


class TestDeterministicK:
    """Tests for deterministic nonce attacks."""

    def test_analyze_rfc6979_implementation(self):
        """Test RFC 6979 analysis."""
        result = analyze_rfc6979_implementation(12345, 11111, Secp256k1.N)
        assert "nonce_bits" in result
        assert result["deterministic"] is True

    def test_detect_sequential_nonce_pattern(self):
        """Test sequential pattern detection."""
        sigs = [
            {"r": 100},
            {"r": 200},
            {"r": 300},
        ]
        result = detect_sequential_nonce_pattern(sigs, Secp256k1.N)
        assert result is None or "pattern" in result

    def test_detect_sequential_nonce_insufficient(self):
        """Test with insufficient signatures."""
        result = detect_sequential_nonce_pattern([{"r": 100}], Secp256k1.N)
        assert result is None

    def test_test_deterministic_nonce_collision(self):
        """Test nonce collision detection."""
        collision = check_deterministic_nonce_collision(1, 2, 111, Secp256k1.N)
        assert isinstance(collision, bool)

    def test_analyze_nonce_entropy(self):
        """Test nonce entropy analysis."""
        result = analyze_nonce_entropy(12345, [111, 222, 333], Secp256k1.N)
        assert "total_nonces" in result

    def test_simulate_nonce_exhaustion(self):
        """Test nonce exhaustion simulation."""
        result = simulate_nonce_exhaustion(12345, Secp256k1.N, 10)
        assert result["iterations_requested"] == 10

    def test_analyze_deterministic_nonce_weakness(self):
        """Test weakness analysis."""
        result = analyze_deterministic_nonce_weakness(12345, [111, 222], Secp256k1.N)
        assert "rfc6979_implementation" in result

    def test_recommend_deterministic_nonce_fix(self):
        """Test recommendation."""
        result = recommend_deterministic_nonce_fix()
        assert "issues" in result


class TestDeterministicKImport:
    """Import test for Secp256k1."""

    def test_import(self):
        from ecdsa_attacks.curves import Secp256k1

        assert Secp256k1.N > 0
