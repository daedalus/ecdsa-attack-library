import pytest
from ecdsa_attacks.protocol_attacks import (
    detect_pkcs1_v15_padding_oracle,
    check_signature_verification_oracle,
    adaptive_chosen_message_attack,
    exist_forgery_with_chosen_messages,
    detect_rogue_key_attack,
    detect_key_substitution,
    analyze_signature_ambiguity,
    check_merkle_damgaard_collision,
    recommend_protocol_level_protections,
)
from ecdsa_attacks.curves import Secp256k1


class TestProtocolAttacks:
    """Tests for protocol-level attacks."""

    def test_detect_pkcs1_v15_padding_oracle(self):
        """Test PKCS oracle detection."""
        sig_bytes = b"\x30\x03\x02\x01\x01"
        result = detect_pkcs1_v15_padding_oracle(sig_bytes, Secp256k1.N, 100)
        assert "signature_length" in result

    def test_check_signature_verification_oracle(self):
        """Test verification oracle analysis."""
        result = check_signature_verification_oracle(True, "none", 0.001)
        assert result["verify_result"] is True
        assert result["potential_oracle"] is False

    def test_check_signature_verification_oracle_slow(self):
        """Test slow verification oracle."""
        result = check_signature_verification_oracle(False, "invalid_r", 0.1)
        assert result["potential_oracle"] is True

    def test_adaptive_chosen_message_attack(self):
        """Test adaptive chosen message attack."""
        result = adaptive_chosen_message_attack(
            0xDEADBEEF,
            (Secp256k1.GX, Secp256k1.GY),
            (Secp256k1.GX, Secp256k1.GY),
            Secp256k1.N,
        )
        assert result["attack_type"] == "adaptive_chosen_message"
        assert result["feasible"] is True

    def test_exist_forgery_with_chosen_messages(self):
        """Test existential forgery detection."""
        msgs = [111, 222, 333]
        sigs = [(100, 200), (150, 250), (200, 300)]
        result = exist_forgery_with_chosen_messages(
            msgs, sigs, (Secp256k1.GX, Secp256k1.GY), Secp256k1.N
        )
        assert "messages_signed" in result

    def test_exist_forgery_mismatch(self):
        """Test with count mismatch."""
        result = exist_forgery_with_chosen_messages(
            [111], [], (Secp256k1.GX, Secp256k1.GY), Secp256k1.N
        )
        assert result is None

    def test_detect_rogue_key_attack(self):
        """Test rogue key attack detection."""
        G = (Secp256k1.GX, Secp256k1.GY)
        participants = [G, (G[0] * 2 % Secp256k1.P, G[1] * 2 % Secp256k1.P)]
        result = detect_rogue_key_attack(G, participants, G)
        assert result["check_performed"] is True

    def test_detect_rogue_key_attack_insufficient(self):
        """Test with insufficient participants."""
        G = (Secp256k1.GX, Secp256k1.GY)
        result = detect_rogue_key_attack(G, [G], G)
        assert result["participants"] < 2

    def test_detect_key_substitution_different(self):
        """Test key substitution detection."""
        result = detect_key_substitution((100, 200), (300, 400))
        assert result is True

    def test_detect_key_substitution_same(self):
        """Test with same keys."""
        key = (100, 200)
        result = detect_key_substitution(key, key)
        assert result is False

    def test_analyze_signature_ambiguity(self):
        """Test signature ambiguity analysis."""
        sigs = [
            {"message_hash": 111},
            {"message_hash": 222},
            {"message_hash": 111},
        ]
        result = analyze_signature_ambiguity(sigs, Secp256k1.N)
        assert result["total_signatures"] == 3

    def test_check_merkle_damgaard_collision(self):
        """Test Merkle-Damgaard collision check."""
        msgs = [111, 222, 333]
        sigs = [(100, 200), (150, 250), (200, 300)]
        result = check_merkle_damgaard_collision(msgs, sigs)
        assert result["message_count"] == 3

    def test_check_merkle_damgaard_mismatch(self):
        """Test with count mismatch."""
        result = check_merkle_damgaard_collision([111], [(100, 200), (150, 250)])
        assert "error" in result

    def test_recommend_protocol_level_protections(self):
        """Test protection recommendations."""
        result = recommend_protocol_level_protections()
        assert "signature_generation" in result
        assert "key_management" in result
