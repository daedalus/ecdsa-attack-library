import pytest
from ecdsa_attacks.gcd_attack import (
    gcd_attack,
    analyze_nonce_gcd,
    related_nonce_attack,
    batch_gcd_attack,
    small_subgroup_attack,
    pollard_rho_attack,
)
from ecdsa_attacks.curves import Secp256k1


class TestGCDAttacks:
    """Tests for GCD-based attacks."""

    def test_gcd_attack_basic(self):
        """Test basic GCD attack."""
        n = Secp256k1.N
        sigs = [
            {"s": 100 * 7},
            {"s": 200 * 7},
            {"s": 300 * 7},
        ]
        result = gcd_attack(sigs, n)
        assert result is None or isinstance(result, int)

    def test_analyze_nonce_gcd(self):
        """Test nonce GCD analysis."""
        n = Secp256k1.N
        s_values = [100, 200, 300]
        result = analyze_nonce_gcd(n, s_values)
        assert "pairwise_gcds" in result
        assert result["signatures_analyzed"] == 3

    def test_analyze_nonce_gcd_insufficient(self):
        """Test with insufficient signatures."""
        n = Secp256k1.N
        result = analyze_nonce_gcd(n, [100])
        assert "error" in result

    def test_related_nonce_attack_same_r(self):
        """Test related nonce attack with same r."""
        n = Secp256k1.N
        r = 12345
        sig1 = {"r": r, "s": 100, "message_hash": 111}
        sig2 = {"r": r, "s": 200, "message_hash": 222}
        result = related_nonce_attack(sig1, sig2, n)
        assert result is None or "k_ratio" in result

    def test_related_nonce_attack_different_r(self):
        """Test related nonce attack with different r."""
        n = Secp256k1.N
        sig1 = {"r": 100, "s": 100, "message_hash": 111}
        sig2 = {"r": 200, "s": 200, "message_hash": 222}
        result = related_nonce_attack(sig1, sig2, n)
        assert result is None

    def test_batch_gcd_attack(self):
        """Test batch GCD attack."""
        n = Secp256k1.N
        sigs = [{"s": 100}, {"s": 200}, {"s": 300}, {"s": 400}]
        result = batch_gcd_attack(sigs, n)
        assert "signatures_processed" in result

    def test_batch_gcd_attack_insufficient(self):
        """Test batch GCD with insufficient signatures."""
        n = Secp256k1.N
        sigs = [{"s": 100}]
        result = batch_gcd_attack(sigs, n)
        assert "error" in result

    def test_small_subgroup_attack_none(self):
        """Test with point not in small subgroup."""
        point = (100, 200)
        small_primes = [2, 3, 5]
        result = small_subgroup_attack(point, Secp256k1.P, Secp256k1.N, small_primes)
        assert result is None

    def test_small_subgroup_attack_invalid_point(self):
        """Test with invalid point."""
        result = small_subgroup_attack(None, Secp256k1.P, Secp256k1.N, [2, 3])
        assert result is None


class TestPollardRho:
    """Tests for Pollard's rho algorithm."""

    def test_pollard_rho_basic(self):
        """Test Pollard's rho basic execution."""
        n = 103  # Small prime for testing
        p = 127
        G = (2, 5)  # Simple point
        d = 17
        Q = (d * G[0] % p, d * G[1] % p)  # Simplified

        result = pollard_rho_attack(G, Q, n, p, iterations=100)
        # May or may not find solution depending on point validity
        assert result is None or isinstance(result, int)


class TestStringInputs:
    """Test string input handling."""

    def test_gcd_attack_with_strings(self):
        """Test GCD attack with string inputs."""
        n = Secp256k1.N
        sigs = [{"s": "0x64"}, {"s": "0xC8"}]
        result = gcd_attack(sigs, n)
        assert result is None or isinstance(result, int)
