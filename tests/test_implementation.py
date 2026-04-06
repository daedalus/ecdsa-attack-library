from ecdsa_attacks.curves import Secp256k1
from ecdsa_attacks.implementation import (
    analyze_implementation_vulnerabilities,
    check_malleability,
    check_signature_validity,
    normalize_signature,
    point_add,
    point_double,
    scalar_mul,
    verify_signature,
)


class TestSignatureValidity:
    """Tests for signature validity checks."""

    def test_valid_signature(self):
        """Test valid signature passes."""
        n = Secp256k1.N
        assert check_signature_validity(100, 200, n)

    def test_invalid_r_zero(self):
        """Test r=0 is invalid."""
        n = Secp256k1.N
        assert not check_signature_validity(0, 200, n)

    def test_invalid_s_zero(self):
        """Test s=0 is invalid."""
        n = Secp256k1.N
        assert not check_signature_validity(100, 0, n)

    def test_invalid_r_equals_n(self):
        """Test r=n is invalid."""
        n = Secp256k1.N
        assert not check_signature_validity(n, 100, n)


class TestMalleability:
    """Tests for signature malleability."""

    def test_malleable_signature(self):
        """Test s > n/2 is malleable."""
        n = Secp256k1.N
        s = n - 1
        assert check_malleability(s, n)

    def test_non_malleable_signature(self):
        """Test s <= n/2 is not malleable."""
        n = Secp256k1.N
        s = n // 4
        assert not check_malleability(s, n)


class TestNormalizeSignature:
    """Tests for signature normalization."""

    def test_normalize_already_small(self):
        """Test normalization when s <= n/2."""
        n = Secp256k1.N
        s = n // 4
        s_norm = normalize_signature(s, n)
        assert s_norm == s

    def test_normalize_large_s(self):
        """Test normalization when s > n/2."""
        n = Secp256k1.N
        s = n - (n // 4)
        s_norm = normalize_signature(s, n)
        assert s_norm == n // 4


class TestCurveOperations:
    """Tests for elliptic curve operations."""

    def test_point_double(self):
        """Test point doubling."""
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)
        double = point_double(G, p)
        assert double is not None

    def test_point_double_identity(self):
        """Test doubling identity point."""
        p = Secp256k1.P
        result = point_double(None, p)
        assert result is None

    def test_point_add(self):
        """Test point addition."""
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)
        G2 = point_double(G, p)
        G3 = point_add(G, G2, p)
        assert G3 is not None

    def test_scalar_mul(self):
        """Test scalar multiplication."""
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)
        result = scalar_mul(2, G, p)
        assert result is not None

    def test_scalar_mul_zero(self):
        """Test scalar multiplication by 0."""
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)
        result = scalar_mul(0, G, p)
        assert result is None


class TestVerifySignature:
    """Tests for signature verification."""

    def test_verify_valid_signature(self):
        """Test verification of valid signature."""
        n = Secp256k1.N
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)

        d = 0x123456789ABCDEF
        Q = scalar_mul(d, G, p)
        assert Q is not None

        k = 0xFEDCBA123456
        R = scalar_mul(k, G, p)
        r = R[0] % n
        h = 0xDEADBEEF
        s = ((h + r * d) * pow(k, -1, n)) % n

        valid = verify_signature(Q, r, s, h, G, n, p)
        assert valid


class TestImplementationVulnerabilities:
    """Tests for implementation vulnerability analysis."""

    def test_analyze_valid_signatures(self):
        """Test analysis of valid signatures."""
        n = Secp256k1.N
        p = Secp256k1.P
        G = (Secp256k1.GX, Secp256k1.GY)

        d = 0x123456789ABCDEF
        Q = scalar_mul(d, G, p)
        assert Q is not None

        k = 0xFEDCBA123456
        R = scalar_mul(k, G, p)
        r = R[0] % n

        sigs = []
        for h in [0x11111111, 0x22222222, 0x33333333]:
            s = ((h + r * d) * pow(k, -1, n)) % n
            sigs.append({"r": r, "s": s, "message_hash": h})

        results = analyze_implementation_vulnerabilities(sigs, Q, G, n, p)

        assert results["verified_valid"] == 3
        assert results["verified_invalid"] == 0
