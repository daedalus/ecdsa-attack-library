from ecdsa_attacks.curves import Secp256k1
from ecdsa_attacks.weak_rng import (
    analyze_nonce_distribution,
    detect_duplicate_nonces,
    detect_weak_nonce_patterns,
)


class TestDetectDuplicateNonces:
    """Tests for duplicate nonce detection."""

    def test_single_duplicate(self):
        """Test detection of single duplicate."""
        sigs = [{"r": 100}, {"r": 100}, {"r": 200}]
        dups = detect_duplicate_nonces(sigs)
        assert len(dups) == 1

    def test_multiple_duplicates(self):
        """Test with multiple duplicate nonces."""
        sigs = [
            {"r": 100},
            {"r": 100},
            {"r": 200},
            {"r": 200},
            {"r": 200},
        ]
        dups = detect_duplicate_nonces(sigs)
        assert len(dups) == 4

    def test_no_duplicates(self):
        """Test with no duplicates."""
        sigs = [{"r": 100}, {"r": 200}, {"r": 300}]
        dups = detect_duplicate_nonces(sigs)
        assert dups == []

    def test_hex_r_values(self):
        """Test with hex string r values."""
        sigs = [{"r": "0x64"}, {"r": "0x64"}, {"r": "0xC8"}]
        dups = detect_duplicate_nonces(sigs)
        assert len(dups) == 1


class TestAnalyzeNonceDistribution:
    """Tests for nonce distribution analysis."""

    def test_analyze_distribution(self):
        """Test basic distribution analysis."""
        sigs = [{"r": 100}, {"r": 200}, {"r": 300}]
        analysis = analyze_nonce_distribution(sigs, Secp256k1.N)

        assert analysis["total_signatures"] == 3
        assert analysis["unique_r_values"] == 3
        assert not analysis["has_duplicates"]

    def test_detect_duplicates_in_distribution(self):
        """Test duplicate detection in distribution."""
        sigs = [{"r": 100}, {"r": 100}, {"r": 200}]
        analysis = analyze_nonce_distribution(sigs, Secp256k1.N)

        assert analysis["has_duplicates"]
        assert analysis["duplicates"] == 1


class TestDetectWeakNoncePatterns:
    """Tests for weak nonce pattern detection."""

    def test_detect_nonce_reuse(self):
        """Test detecting nonce reuse pattern."""
        sigs = [
            {"r": 100, "s": 200, "message_hash": 1},
            {"r": 100, "s": 300, "message_hash": 2},
        ]
        patterns = detect_weak_nonce_patterns(sigs, Secp256k1.N)

        assert patterns["nonce_reuse"]

    def test_no_weak_patterns(self):
        """Test with no weak patterns."""
        sigs = [
            {"r": 100, "s": 200, "message_hash": 1},
            {"r": 150, "s": 250, "message_hash": 2},
        ]
        patterns = detect_weak_nonce_patterns(sigs, Secp256k1.N)

        assert not patterns["nonce_reuse"]
        assert (
            "low entropy" not in patterns["details"][0] if patterns["details"] else True
        )
