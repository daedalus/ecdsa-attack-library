import pytest
from ecdsa_attacks.signature_mult import (
    signature_multiplication_attack,
    detect_signature_homomorphic_attack,
    analyze_scalar_multiplication_leakage,
    detect_differential_signature_attack,
    analyze_signature_chaining,
    detect_signature_collision_attack,
    analyze_batch_signature_vulnerability,
    recommend_multiplication_fixes,
)
from ecdsa_attacks.curves import Secp256k1


class TestSignatureMult:
    """Tests for signature multiplication attacks."""

    def test_signature_multiplication_attack(self):
        """Test signature multiplication analysis."""
        sig1 = (100, 200)
        sig2 = (100, 300)
        result = signature_multiplication_attack(sig1, sig2, Secp256k1.N)
        assert result is not None

    def test_detect_signature_homomorphic_attack(self):
        """Test homomorphic attack detection."""
        sigs = [
            {"r": 100, "s": 200, "message_hash": 111},
            {"r": 100, "s": 300, "message_hash": 111},
        ]
        result = detect_signature_homomorphic_attack(
            sigs, (100, 200), (Secp256k1.GX, Secp256k1.GY), Secp256k1.N
        )
        assert result is not None

    def test_detect_signature_homomorphic_insufficient(self):
        """Test with insufficient signatures."""
        sigs = [{"r": 100, "s": 200, "message_hash": 111}]
        result = detect_signature_homomorphic_attack(
            sigs, (100, 200), (Secp256k1.GX, Secp256k1.GY), Secp256k1.N
        )
        assert result is None

    def test_analyze_scalar_multiplication_leakage(self):
        """Test scalar multiplication leakage."""
        result = analyze_scalar_multiplication_leakage(
            100, 200, 300, 400, 111, 222, Secp256k1.N
        )
        assert result is None or "leakage_detected" in result

    def test_detect_differential_signature_attack(self):
        """Test differential attack detection."""
        sig1 = {"r": 100, "s": 200}
        sig2 = {"r": 100, "s": 300}
        result = detect_differential_signature_attack(sig1, sig2, Secp256k1.N)
        assert result["attack_type"] == "nonce_correlation"

    def test_analyze_signature_chaining(self):
        """Test signature chaining analysis."""
        sigs = [{"r": 100}, {"r": 200}, {"r": 300}]
        result = analyze_signature_chaining(sigs, Secp256k1.N)
        assert result["chain_length"] == 3

    def test_detect_signature_collision_attack(self):
        """Test collision detection."""
        sigs = [{"r": 100}, {"r": 100}]
        msgs = [111, 111]
        result = detect_signature_collision_attack(sigs, msgs)
        assert result is not None

    def test_detect_signature_collision_none(self):
        """Test with no collision."""
        sigs = [{"r": 100}, {"r": 200}]
        msgs = [111, 222]
        result = detect_signature_collision_attack(sigs, msgs)
        assert result is None

    def test_analyze_batch_signature_vulnerability(self):
        """Test batch signature vulnerability."""
        sigs = [{"r": 100, "s": 200}, {"r": 100, "s": 300}]
        result = analyze_batch_signature_vulnerability(sigs, Secp256k1.N)
        assert result["nonce_reuse_in_batch"] is True

    def test_recommend_multiplication_fixes(self):
        """Test multiplication fix recommendations."""
        result = recommend_multiplication_fixes()
        assert "nonce_generation" in result
