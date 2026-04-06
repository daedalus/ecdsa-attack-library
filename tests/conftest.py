import sys
from pathlib import Path

import pytest

src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))


@pytest.fixture
def secp256k1_n():
    """Return secp256k1 curve order."""
    return 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@pytest.fixture
def secp256k1_p():
    """Return secp256k1 field prime."""
    return 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


@pytest.fixture
def secp256k1_generator():
    """Return secp256k1 generator point."""
    return (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    )


@pytest.fixture
def sample_private_key():
    """Return a sample private key for testing."""
    return 0x123456789ABCDEF0FEDCBA9876543210


@pytest.fixture
def sample_message_hashes():
    """Return sample message hashes for testing."""
    return [0x1111111111111111, 0x2222222222222222, 0x3333333333333333]
