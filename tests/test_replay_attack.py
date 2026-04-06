import pytest
import time
from ecdsa_attacks.replay_attack import (
    detect_replay_attack,
    check_eip155_compliance,
    estimate_replay_window,
    generate_replay_protected_message,
    check_nonce_uniqueness,
    validate_sequence_numbers,
    simulate_replay_attack,
    recommend_replay_protection,
    SignatureMetadata,
)


class TestReplayAttack:
    """Tests for replay attack detection."""

    def test_detect_replay_attack_basic(self):
        """Test basic replay detection."""
        sigs = [
            SignatureMetadata((100, 200), 111, timestamp=1000),
            SignatureMetadata((100, 300), 222, timestamp=2000),
        ]
        result = detect_replay_attack(sigs)
        assert result["total_signatures"] == 2

    def test_detect_replay_attack_chain_mismatch(self):
        """Test with chain ID mismatch."""
        sigs = [
            SignatureMetadata((100, 200), 111, chain_id=1),
        ]
        result = detect_replay_attack(sigs, current_chain_id=2)
        assert len(result["chain_id_mismatches"]) == 1

    def test_check_eip155_compliance(self):
        """Test EIP-155 compliance check."""
        sigs = [
            {"r": 100, "s": 200, "chain_id": 1},
            {"r": 150, "s": 250},
        ]
        chain_ids = [1, 1]
        result = check_eip155_compliance(sigs, chain_ids)
        assert result["total"] == 2

    def test_check_eip155_compliance_mismatch(self):
        """Test with count mismatch."""
        result = check_eip155_compliance([{"r": 100}], [1, 2])
        assert "error" in result

    def test_estimate_replay_window_with_timestamps(self):
        """Test replay window estimation."""
        now = int(time.time())
        sigs = [
            SignatureMetadata((100, 200), 111, timestamp=now - 86400),
            SignatureMetadata((150, 250), 222, timestamp=now),
        ]
        result = estimate_replay_window(sigs, now)
        assert result["has_timestamps"] is True
        assert result["window_seconds"] > 0

    def test_estimate_replay_window_no_timestamps(self):
        """Test without timestamps."""
        sigs = [
            SignatureMetadata((100, 200), 111),
        ]
        result = estimate_replay_window(sigs)
        assert result["has_timestamps"] is False

    def test_generate_replay_protected_message(self):
        """Test replay-protected message generation."""
        msg = 0xDEADBEEF
        protected = generate_replay_protected_message(msg, 1, 0)
        assert protected > 0

    def test_check_nonce_uniqueness(self):
        """Test nonce uniqueness check."""
        sigs = [
            {"nonce": 0},
            {"nonce": 1},
            {"nonce": 2},
        ]
        result = check_nonce_uniqueness(sigs, "0x1234")
        assert result["total_signatures"] == 3
        assert result["unique_nonce_count"] == 3

    def test_check_nonce_uniqueness_duplicates(self):
        """Test with duplicate nonces."""
        sigs = [
            {"nonce": 0},
            {"nonce": 1},
            {"nonce": 0},
        ]
        result = check_nonce_uniqueness(sigs, "0x1234")
        assert len(result["duplicate_nonces"]) == 1

    def test_validate_sequence_numbers(self):
        """Test sequence validation."""
        sigs = [
            {"sequence": 0},
            {"sequence": 1},
            {"sequence": 2},
        ]
        result = validate_sequence_numbers(sigs)
        assert result["has_sequences"] is True
        assert result["is_continuous"] is True

    def test_validate_sequence_numbers_no_sequences(self):
        """Test with no sequences."""
        sigs = [{"r": 100}]
        result = validate_sequence_numbers(sigs)
        assert result["has_sequences"] is False

    def test_simulate_replay_attack(self):
        """Test replay attack simulation."""
        hist_sig = SignatureMetadata(
            (100, 200), 111, chain_id=1, nonce=0, timestamp=int(time.time())
        )
        result = simulate_replay_attack(hist_sig, target_chain_id=1, target_nonce=1)
        assert "replay_possible" in result

    def test_recommend_replay_protection(self):
        """Test protection recommendations."""
        result = recommend_replay_protection()
        assert "mechanisms" in result
        assert len(result["mechanisms"]) > 0
