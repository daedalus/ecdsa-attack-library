import pytest

from ecdsa_attacks.signature import (
    normalize_signature,
    parse_composite_signature,
    parse_der_signature,
    parse_signature,
    signature_from_hex,
    signature_to_der,
    signature_to_hex,
)


class TestDERParsing:
    """Tests for DER signature parsing."""

    def test_parse_der_basic(self):
        """Test parsing basic DER signature."""
        r = 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20
        s = 0x2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40
        der = signature_to_der(r, s)

        r_parsed, s_parsed = parse_der_signature(der)
        assert r_parsed == r
        assert s_parsed == s

    def test_parse_der_short_r(self):
        """Test DER with short r component (leading zeros)."""
        r = 0x001234567890ABCDEF
        s = 0xDEADBEEF12345678
        der = signature_to_der(r, s)

        r_parsed, s_parsed = parse_der_signature(der)
        assert r_parsed == r
        assert s_parsed == s

    def test_invalid_der_too_short(self):
        """Test DER that is too short."""
        with pytest.raises(ValueError, match="too short"):
            parse_der_signature(b"\x30\x01")

    def test_invalid_der_sequence_marker(self):
        """Test DER with invalid sequence marker."""
        with pytest.raises(ValueError, match="too short|sequence marker"):
            parse_der_signature(b"\x00\x02\x01\x01\x02\x01\x02")


class TestDEREncoding:
    """Tests for DER signature encoding."""

    def test_signature_to_der_basic(self):
        """Test basic DER encoding."""
        r = 0x0102030405060708
        s = 0x090A0B0C0D0E0F10
        der = signature_to_der(r, s)

        assert der[0] == 0x30
        assert der[2] == 0x02

    def test_der_roundtrip(self):
        """Test DER encode/decode roundtrip."""
        r = 0xDEADBEEF1234567890ABCDEF1234567890
        s = 0xCAFEBABE1234567890ABCDEF1234567890

        der = signature_to_der(r, s)
        r_out, s_out = parse_der_signature(der)

        assert r_out == r
        assert s_out == s


class TestParseCompositeSignature:
    """Tests for composite signature parsing."""

    def test_hex_with_colon(self):
        """Test parsing hex with colon separator."""
        sig = "deadbeef:cafebabe"
        r, s = parse_composite_signature(sig)
        assert r == 0xDEADBEEF
        assert s == 0xCAFEBABE

    def test_hex_with_0x(self):
        """Test parsing hex with 0x prefix."""
        sig = "0xdeadbeef:0xcafebabe"
        r, s = parse_composite_signature(sig)
        assert r == 0xDEADBEEF
        assert s == 0xCAFEBABE


class TestNormalizeSignature:
    """Tests for signature normalization."""

    def test_normalize_small_s(self):
        """Test normalization with small s."""
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        s = n // 4
        _, s_norm = normalize_signature(0, s, n)
        assert s_norm == s

    def test_normalize_large_s(self):
        """Test normalization with large s."""
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        s = n - (n // 4)
        _, s_norm = normalize_signature(0, s, n)
        assert s_norm == n // 4


class TestSignatureHex:
    """Tests for hex encoding/decoding."""

    def test_signature_to_hex(self):
        """Test hex encoding."""
        r = 0xDEADBEEF12345678
        s = 0xCAFEBABE87654321
        hex_str = signature_to_hex(r, s)
        assert "deadbeef" in hex_str
        assert "cafebabe" in hex_str

    def test_signature_from_hex(self):
        """Test hex decoding."""
        hex_str = "deadbeef12345678:cafebabe87654321"
        r, s = signature_from_hex(hex_str, sep=":")
        assert r == 0xDEADBEEF12345678
        assert s == 0xCAFEBABE87654321


class TestParseSignature:
    """Tests for unified signature parser."""

    def test_parse_tuple(self):
        """Test parsing tuple."""
        r, s = parse_signature((0xDEADBEEF, 0xCAFEBABE))
        assert r == 0xDEADBEEF
        assert s == 0xCAFEBABE

    def test_parse_dict(self):
        """Test parsing dict."""
        r, s = parse_signature({"r": "0xDEADBEEF", "s": "0xCAFEBABE"})
        assert r == 0xDEADBEEF
        assert s == 0xCAFEBABE

    def test_parse_dict_decimal(self):
        """Test parsing dict with decimal strings."""
        r, s = parse_signature({"r": "3735928559", "s": "3405691582"})
        assert r == 0xDEADBEEF
        assert s == 0xCAFEBABE

    def test_parse_unrecognized(self):
        """Test parsing unrecognized type."""
        with pytest.raises(ValueError, match="Cannot parse"):
            parse_signature(12345)
