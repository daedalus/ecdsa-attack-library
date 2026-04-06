import pytest
from ecdsa_attacks.threshold_attacks import (
    detect_rogue_key_in_multisig,
    analyze_threshold_signature_sharing,
    detect_partial_signature_leak,
    analyze_commitment_phase,
    detect_mu_sig_weakness,
    analyze_threshold_key_generation,
    detect_shamir_secret_sharing_weakness,
    analyze_broadcast_channel_attack,
    recommend_threshold_protections,
)
from ecdsa_attacks.curves import Secp256k1


class TestThresholdAttacks:
    """Tests for threshold signature attacks."""

    def test_detect_rogue_key_in_multisig(self):
        """Test rogue key detection."""
        G = (Secp256k1.GX, Secp256k1.GY)
        pubs = [G, (G[0] * 2 % Secp256k1.P, G[1] * 2 % Secp256k1.P)]
        result = detect_rogue_key_in_multisig(pubs, G, G, Secp256k1.P)
        assert result is not None

    def test_detect_rogue_key_insufficient(self):
        """Test with insufficient participants."""
        G = (Secp256k1.GX, Secp256k1.GY)
        result = detect_rogue_key_in_multisig([G], G, G, Secp256k1.P)
        assert result is None

    def test_analyze_threshold_signature_sharing(self):
        """Test threshold sharing analysis."""
        result = analyze_threshold_signature_sharing(5, 3, 5)
        assert result["threshold"] == 3
        assert result["threshold_met"] is True

    def test_detect_partial_signature_leak(self):
        """Test partial signature leak detection."""
        partials = [{"r": 100}, {"r": 200}, {"r": 300}]
        result = detect_partial_signature_leak(partials, Secp256k1.N, 2)
        assert result["leak_detected"] is False

    def test_detect_partial_signature_leak_duplicate(self):
        """Test with duplicate r."""
        partials = [{"r": 100}, {"r": 100}, {"r": 300}]
        result = detect_partial_signature_leak(partials, Secp256k1.N, 2)
        assert result["leak_detected"] is True

    def test_analyze_commitment_phase(self):
        """Test commitment phase analysis."""
        commitments = [{"point": "abc"}, {"point": "def"}]
        result = analyze_commitment_phase(commitments, b"challenge")
        assert result["commitment_count"] == 2

    def test_detect_mu_sig_weakness(self):
        """Test MuSig weakness detection."""
        G = (Secp256k1.GX, Secp256k1.GY)
        pubs = [G, G]  # Duplicate
        result = detect_mu_sig_weakness(pubs, G, b"transcript")
        assert result["correct_aggregation"] is False

    def test_analyze_threshold_key_generation(self):
        """Test threshold key generation analysis."""
        shares = [{"share_id": 1}, {"share_id": 2}]
        result = analyze_threshold_key_generation(shares, 3, 5)
        assert result["reconstruction_possible"] is False

    def test_detect_shamir_secret_sharing_weakness(self):
        """Test Shamir secret sharing weakness."""
        result = detect_shamir_secret_sharing_weakness([1, 2, 3], 3, Secp256k1.N)
        assert result["weakness"] == "none"

    def test_detect_shamir_duplicate(self):
        """Test duplicate share detection."""
        result = detect_shamir_secret_sharing_weakness([1, 1, 3], 3, Secp256k1.N)
        assert result["weakness"] == "duplicate_shares"

    def test_analyze_broadcast_channel_attack(self):
        """Test broadcast channel attack."""
        sigs = [{"signer_id": "a"}, {"signer_id": "b"}]
        result = analyze_broadcast_channel_attack(sigs, ["a", "b"], 2)
        assert result["all_received"] is True

    def test_recommend_threshold_protections(self):
        """Test threshold protection recommendations."""
        result = recommend_threshold_protections()
        assert "key_generation" in result
