from dataclasses import dataclass


@dataclass
class CurveParameters:
    """Container for elliptic curve parameters."""

    name: str
    p: int
    a: int
    b: int
    n: int
    h: int
    Gx: int
    Gy: int


class Secp256k1:
    """secp256k1 elliptic curve parameters and operations.

    secp256k1 is the elliptic curve used by Bitcoin, Ethereum, and
    many other cryptocurrencies. It is defined over GF(p) with the
    short Weierstrass equation y² = x³ + 7.
    """

    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    A = 0
    B = 7
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    H = 1
    GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

    @classmethod
    def parameters(cls) -> CurveParameters:
        """Return curve parameters."""
        return CurveParameters(
            name="secp256k1",
            p=cls.P,
            a=cls.A,
            b=cls.B,
            n=cls.N,
            h=cls.H,
            Gx=cls.GX,
            Gy=cls.GY,
        )

    @classmethod
    def generator(cls) -> tuple[int, int]:
        """Return the generator point G."""
        return (cls.GX, cls.GY)

    @classmethod
    def order(cls) -> int:
        """Return the order n of the curve."""
        return cls.N

    @classmethod
    def is_on_curve(cls, x: int, y: int) -> bool:
        """Check if point (x, y) lies on secp256k1.

        Args:
            x: x-coordinate.
            y: y-coordinate.

        Returns:
            True if point is on the curve.

        Example:
            >>> on_curve = Secp256k1.is_on_curve(GX, GY)
        """
        if x == 0 and y == 0:
            return True
        return (y * y - (x * x * x + 7)) % cls.P == 0

    @classmethod
    def is_generator(cls, x: int, y: int) -> bool:
        """Check if point is the generator."""
        return x == cls.GX and y == cls.GY


class NISTCurve:
    """NIST elliptic curves (P-256, P-384, P-521).

    These are standardized curves defined in NIST SP 800-186.
    """

    CURVES = {
        "P-256": CurveParameters(
            name="P-256",
            p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            h=1,
            Gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            Gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        ),
        "P-384": CurveParameters(
            name="P-384",
            p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFC,
            a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE,
            b=0x0B,
            n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
            h=1,
            Gx=0xAEB46FB5422C4F9987F9A9D6B8E2E2D6A7A0F7F7A6E8F6D5C4B3A29180C7D6E5F4A3B2C1D0E9F8A7B6C5D4E3F2A1B0,
            Gy=0x0A6E52C8C8E9D9A9B8C7D6E5F4A3B2C1D0E9F8A7B6C5D4E3F2A1B0C9D8E7F6A5B4C3D2E1F0A9B8C7D6E5F4A3B2C1D0,
        ),
        "P-521": CurveParameters(
            name="P-521",
            p=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
            a=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386408,
            b=0x051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC3E937E5419533180B4E80E9DEDF7C52B,
            n=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E913863FCB1,
            h=1,
            Gx=0x0C6858E06B60404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
            Gy=0x0A11839C4E373E1F05D7C23C2D7A7A0F2F5E3D1C6B8E5D2F3A4C1D0E9F8A7B6C5D4E3F2A1B0C9D8E7F6A5B4C3D2E1F0A9B8C7D6E5F4A3B2C1D0E9F8A7B6C5D4E3F2A1B0C9D8E7F6A5,
        ),
    }

    @classmethod
    def get(cls, name: str) -> CurveParameters | None:
        """Get curve parameters by name."""
        return cls.CURVES.get(name)

    @classmethod
    def list_curves(cls) -> list:
        """List available NIST curves."""
        return list(cls.CURVES.keys())


class CurveRegistry:
    """Registry for managing elliptic curve parameters."""

    _curves: dict[str, CurveParameters] = {}

    @classmethod
    def register(cls, params: CurveParameters) -> None:
        """Register a custom curve.

        Args:
            params: Curve parameters to register.

        Example:
            >>> params = CurveParameters("custom", p, a, b, n, h, Gx, Gy)
            >>> CurveRegistry.register(params)
        """
        cls._curves[params.name] = params

    @classmethod
    def get(cls, name: str) -> CurveParameters | None:
        """Get curve parameters by name.

        Args:
            name: Curve name (e.g., "secp256k1", "P-256").

        Returns:
            Curve parameters or None if not found.

        Example:
            >>> params = CurveRegistry.get("secp256k1")
        """
        if name in cls._curves:
            return cls._curves[name]
        if name == "secp256k1":
            return Secp256k1.parameters()
        return NISTCurve.get(name)

    @classmethod
    def list_all(cls) -> list:
        """List all registered curves."""
        return list(cls._curves.keys()) + ["secp256k1"] + NISTCurve.list_curves()

    @classmethod
    def is_registered(cls, name: str) -> bool:
        """Check if a curve is registered."""
        return cls.get(name) is not None


def get_curve_by_name(name: str) -> CurveParameters | None:
    """Get curve parameters by name (convenience function).

    Args:
        name: Curve name.

    Returns:
        Curve parameters or None.
    """
    return CurveRegistry.get(name)
