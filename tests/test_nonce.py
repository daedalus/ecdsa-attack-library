import hypothesis.strategies as st
import pytest
from hypothesis import given, settings

from ecdsa_attacks.curves import Secp256k1
from ecdsa_attacks.nonce import (
    detect_nonce_reuse,
    recover_k_from_reuse,
    recover_private_key_from_nonce_reuse,
    recover_private_key_from_two_signatures,
    validate_signature_components,
)


class TestRecoverKFromReuse:
    """Tests for nonce recovery from signature reuse."""

    def test_basic_k_recovery(self):
        """Test basic k recovery with known values."""
        n = Secp256k1.N

        k = 0x123456789ABCDEF
        d = 0xFEDCBA9876543210
        h1 = 0x1111111111111111
        h2 = 0x2222222222222222

        r = k % n
        s1 = ((h1 + r * d) * pow(k, -1, n)) % n
        s2 = ((h2 + r * d) * pow(k, -1, n)) % n

        k_recovered = recover_k_from_reuse(r, s1, s2, h1, h2, n)
        assert k_recovered == k

    def test_same_message_raises(self):
        """Same message hash should raise ValueError."""
        n = Secp256k1.N
        r = 12345
        s1 = 67890
        s2 = 11111
        h = 99999

        with pytest.raises(ValueError, match="Same message hash"):
            recover_k_from_reuse(r, s1, s2, h, h, n)

    def test_identical_signatures_raises(self):
        """Identical signatures should raise ValueError."""
        n = Secp256k1.N
        r = 12345
        s = 67890
        h1 = 11111
        h2 = 22222

        with pytest.raises(ValueError, match="Identical signatures"):
            recover_k_from_reuse(r, s, s, h1, h2, n)


class TestRecoverPrivateKey:
    """Tests for private key recovery."""

    @given(
        k=st.integers(min_value=1, max_value=2**256 - 1),
        d=st.integers(min_value=1, max_value=2**256 - 1),
        h=st.integers(min_value=1, max_value=2**256 - 1),
    )
    @settings(max_examples=10)
    def test_private_key_recovery(self, k, d, h):
        """Test private key recovery from known nonce."""
        n = Secp256k1.N
        k = k % n
        d = d % n

        r = k % n
        s = ((h + r * d) * pow(k, -1, n)) % n

        d_recovered = recover_private_key_from_nonce_reuse(r, s, k, h, n)
        assert d_recovered == d

    def test_two_signature_recovery(self):
        """Test combined k and d recovery."""
        n = Secp256k1.N

        k = 0xDEADBEEF12345678
        d = 0xCAFEBABE87654321
        h1 = 0x11111111
        h2 = 0x22222222

        r = k % n
        s1 = ((h1 + r * d) * pow(k, -1, n)) % n
        s2 = ((h2 + r * d) * pow(k, -1, n)) % n

        k_recovered, d_recovered = recover_private_key_from_two_signatures(
            r, s1, s2, h1, h2, n
        )

        assert k_recovered == k
        assert d_recovered == d


class TestDetectNonceReuse:
    """Tests for nonce reuse detection."""

    def test_detect_single_duplicate(self):
        """Test detection of a single duplicate nonce."""
        signatures = [
            {"r": 100, "s": 200, "message_hash": 1},
            {"r": 100, "s": 300, "message_hash": 2},
            {"r": 150, "s": 250, "message_hash": 3},
        ]

        duplicates = detect_nonce_reuse(signatures)
        assert len(duplicates) == 1
        assert (0, 1) in duplicates

    def test_detect_multiple_duplicates(self):
        """Test detection of multiple duplicate nonces."""
        signatures = [
            {"r": 100, "s": 200, "message_hash": 1},
            {"r": 100, "s": 300, "message_hash": 2},
            {"r": 150, "s": 250, "message_hash": 3},
            {"r": 150, "s": 350, "message_hash": 4},
        ]

        duplicates = detect_nonce_reuse(signatures)
        assert len(duplicates) == 2

    def test_no_duplicates(self):
        """Test with no duplicate nonces."""
        signatures = [
            {"r": 100, "s": 200, "message_hash": 1},
            {"r": 150, "s": 250, "message_hash": 2},
            {"r": 200, "s": 300, "message_hash": 3},
        ]

        duplicates = detect_nonce_reuse(signatures)
        assert duplicates == []

    def test_missing_r_ignored(self):
        """Signatures without r should be ignored."""
        signatures = [
            {"r": 100, "s": 200},
            {"s": 300},
            {"r": 100, "s": 400},
        ]

        duplicates = detect_nonce_reuse(signatures)
        assert len(duplicates) == 1


class TestValidateSignatureComponents:
    """Tests for signature validation."""

    def test_valid_signature(self):
        """Test valid signature components."""
        n = Secp256k1.N
        assert validate_signature_components(100, 200, n)

    def test_zero_r_rejected(self):
        """r=0 should be rejected."""
        n = Secp256k1.N
        assert not validate_signature_components(0, 200, n)

    def test_zero_s_rejected(self):
        """s=0 should be rejected."""
        n = Secp256k1.N
        assert not validate_signature_components(100, 0, n)

    def test_r_equals_n_rejected(self):
        """r=n should be rejected."""
        n = Secp256k1.N
        assert not validate_signature_components(n, 100, n)

    def test_s_equals_n_rejected(self):
        """s=n should be rejected."""
        n = Secp256k1.N
        assert not validate_signature_components(100, n, n)
