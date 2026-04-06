from ecdsa_attacks.curves import (
    CurveParameters,
    CurveRegistry,
    NISTCurve,
    Secp256k1,
    get_curve_by_name,
)


class TestSecp256k1:
    """Tests for secp256k1 curve."""

    def test_parameters(self):
        """Test getting curve parameters."""
        params = Secp256k1.parameters()
        assert params.name == "secp256k1"
        assert params.p == Secp256k1.P

    def test_generator(self):
        """Test getting generator point."""
        G = Secp256k1.generator()
        assert G == (Secp256k1.GX, Secp256k1.GY)

    def test_order(self):
        """Test getting curve order."""
        assert Secp256k1.order() == Secp256k1.N

    def test_is_on_curve_generator(self):
        """Test generator is on curve."""
        assert Secp256k1.is_on_curve(Secp256k1.GX, Secp256k1.GY)

    def test_is_generator(self):
        """Test generator identification."""
        assert Secp256k1.is_generator(Secp256k1.GX, Secp256k1.GY)

    def test_is_generator_false(self):
        """Test non-generator returns false."""
        assert not Secp256k1.is_generator(100, 200)


class TestNISTCurve:
    """Tests for NIST curves."""

    def test_get_p256(self):
        """Test getting P-256 parameters."""
        params = NISTCurve.get("P-256")
        assert params is not None
        assert params.name == "P-256"

    def test_get_p384(self):
        """Test getting P-384 parameters."""
        params = NISTCurve.get("P-384")
        assert params is not None
        assert params.name == "P-384"

    def test_get_p521(self):
        """Test getting P-521 parameters."""
        params = NISTCurve.get("P-521")
        assert params is not None
        assert params.name == "P-521"

    def test_list_curves(self):
        """Test listing available curves."""
        curves = NISTCurve.list_curves()
        assert "P-256" in curves
        assert "P-384" in curves

    def test_get_nonexistent(self):
        """Test getting nonexistent curve."""
        assert NISTCurve.get("nonexistent") is None


class TestCurveRegistry:
    """Tests for curve registry."""

    def test_get_secp256k1(self):
        """Test getting secp256k1 from registry."""
        params = CurveRegistry.get("secp256k1")
        assert params is not None
        assert params.name == "secp256k1"

    def test_get_nist_curve(self):
        """Test getting NIST curve from registry."""
        params = CurveRegistry.get("P-256")
        assert params is not None

    def test_register_custom_curve(self):
        """Test registering custom curve."""
        params = CurveParameters("test", 1, 0, 1, 1, 1, 0, 1)
        CurveRegistry.register(params)
        retrieved = CurveRegistry.get("test")
        assert retrieved is not None
        assert retrieved.name == "test"

    def test_list_all(self):
        """Test listing all curves."""
        curves = CurveRegistry.list_all()
        assert "secp256k1" in curves
        assert "P-256" in curves

    def test_is_registered(self):
        """Test checking if curve is registered."""
        assert CurveRegistry.is_registered("secp256k1")
        assert not CurveRegistry.is_registered("nonexistent")


class TestGetCurveByName:
    """Tests for convenience function."""

    def test_get_secp256k1(self):
        """Test getting secp256k1."""
        params = get_curve_by_name("secp256k1")
        assert params is not None

    def test_get_p256(self):
        """Test getting P-256."""
        params = get_curve_by_name("P-256")
        assert params is not None

    def test_get_nonexistent(self):
        """Test getting nonexistent curve."""
        assert get_curve_by_name("nonexistent") is None
