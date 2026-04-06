import pytest
from ecdsa_attacks.malleability import (
    detect_malleability,
    normalize_to_low_s,
    generate_malleable_variant,
    is_canonical_signature,
    analyze_signature_canonicality,
    exploit_malleability_for_replay,
    detect_transaction_malleability,
    validate_bip62_compliance,
    generate_non_malleable_signature,
    check_signature_forgery_via_malleability,
)
from ecdsa_attacks.curves import Secp256k1


class TestMalleability:
    """Tests for signature malleability."""

    def test_detect_malleability_low_s(self):
        """Test detection with low s."""
        n = Secp256k1.N
        s = n // 4
        result = detect_malleability(s, n)
        assert result is False

    def test_detect_malleability_high_s(self):
        """Test detection with high s."""
        n = Secp256k1.N
        s = n - (n // 4)
        result = detect_malleability(s, n)
        assert result is True

    def test_normalize_to_low_s_already_low(self):
        """Test normalization when already low."""
        n = Secp256k1.N
        s = n // 4
        result = normalize_to_low_s(s, n)
        assert result == s

    def test_normalize_to_low_s_high(self):
        """Test normalization when high."""
        n = Secp256k1.N
        s = n - (n // 4)
        result = normalize_to_low_s(s, n)
        assert result == n // 4

    def test_generate_malleable_variant(self):
        """Test generating malleable variant."""
        n = Secp256k1.N
        r = 100
        s = n // 4
        r_mal, s_mal = generate_malleable_variant(r, s, n)
        assert r_mal == r
        assert s_mal == n - s

    def test_is_canonical_signature(self):
        """Test canonical signature check."""
        n = Secp256k1.N
        assert is_canonical_signature(100, n // 4, n)
        assert not is_canonical_signature(0, 100, n)
        assert not is_canonical_signature(100, 0, n)

    def test_analyze_signature_canonicality(self):
        """Test canonicality analysis."""
        n = Secp256k1.N
        sigs = [
            {"r": 100, "s": n // 4},
            {"r": 200, "s": n - (n // 4)},
        ]
        result = analyze_signature_canonicality(sigs, n)
        assert result["total"] == 2
        assert result["canonical"] == 1
        assert result["malleable"] == 1

    def test_analyze_signature_canonicality_with_strings(self):
        """Test with string inputs."""
        n = Secp256k1.N
        sigs = [
            {"r": "0x64", "s": "0xC8"},
        ]
        result = analyze_signature_canonicality(sigs, n)
        assert result["total"] == 1

    def test_exploit_malleability_for_replay(self):
        """Test malleability for replay."""
        n = Secp256k1.N
        sig = {"r": 100, "s": n - (n // 4)}
        result = exploit_malleability_for_replay(sig, n)
        assert "original" in result
        assert "normalized" in result

    def test_exploit_malleability_invalid_sig(self):
        """Test with invalid signature."""
        n = Secp256k1.N
        result = exploit_malleability_for_replay({}, n)
        assert "error" in result

    def test_detect_transaction_malleability(self):
        """Test transaction malleability detection."""
        n = Secp256k1.N
        sigs = [
            {"r": 100, "s": n // 4},
            {"r": 200, "s": n - (n // 4)},
        ]
        hashes = ["tx1", "tx2"]
        result = detect_transaction_malleability(sigs, n, hashes)
        assert result["total_transactions"] == 2
        assert len(result["malleable_txs"]) == 1

    def test_detect_transaction_malleability_mismatch(self):
        """Test with count mismatch."""
        n = Secp256k1.N
        sigs = [{"r": 100, "s": 200}]
        hashes = []
        result = detect_transaction_malleability(sigs, n, hashes)
        assert "error" in result

    def test_validate_bip62_compliance(self):
        """Test BIP-62 compliance validation."""
        n = Secp256k1.N
        sig = {"r": 100, "s": n - (n // 4)}
        result = validate_bip62_compliance(sig, n)
        assert result["compliant"] is False

    def test_validate_bip62_compliance_missing(self):
        """Test with missing components."""
        result = validate_bip62_compliance({}, Secp256k1.N)
        assert result["compliant"] is False

    def test_generate_non_malleable_signature(self):
        """Test generating non-malleable signature."""
        n = Secp256k1.N
        r, s = generate_non_malleable_signature(100, n - (n // 4), n)
        assert s <= n // 2

    def test_check_signature_forgery_via_malleability(self):
        """Test forgery detection via malleability."""
        n = Secp256k1.N
        claimed = {"r": 100, "s": n // 4}
        observed = {"r": 100, "s": n - (n // 4)}
        result = check_signature_forgery_via_malleability(claimed, observed, n)
        assert result["forgery_via_malleability"] is True

    def test_check_signature_forgery_different_r(self):
        """Test forgery with different r."""
        n = Secp256k1.N
        claimed = {"r": 100, "s": 200}
        observed = {"r": 200, "s": 200}
        result = check_signature_forgery_via_malleability(claimed, observed, n)
        assert result["forgery_via_malleability"] is False
