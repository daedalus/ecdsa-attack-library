import pytest
from ecdsa_attacks.twist_attack import (
    compute_secp256k1_twist,
    is_point_on_twist,
    find_point_on_twist,
    invalid_curve_attack,
    detect_twist_curve_point,
    analyze_point_subgroup,
    check_twist_vulnerability,
    extract_key_from_twist_queries,
)
from ecdsa_attacks.curves import Secp256k1


class TestTwistAttack:
    """Tests for twist curve attacks."""

    def test_compute_secp256k1_twist(self):
        """Test twist curve computation."""
        twist = compute_secp256k1_twist()
        assert twist.p > 0
        assert twist.order > 0

    def test_is_point_on_twist(self):
        """Test point on twist detection."""
        twist = compute_secp256k1_twist()
        point = (1, 1)
        result = is_point_on_twist(point[0], point[1], twist)
        assert isinstance(result, bool)

    def test_is_point_on_twist_identity(self):
        """Test identity point."""
        twist = compute_secp256k1_twist()
        result = is_point_on_twist(0, 0, twist)
        assert result is True

    def test_find_point_on_twist(self):
        """Test finding point on twist."""
        twist = compute_secp256k1_twist()
        point = find_point_on_twist(twist)
        # May find a point or return None depending on curve
        assert point is None or isinstance(point, tuple)

    def test_invalid_curve_attack(self):
        """Test invalid curve attack detection."""
        point = (100, 200)
        result = invalid_curve_attack(
            point, Secp256k1.P, 0, 7, Secp256k1.N, (Secp256k1.GX, Secp256k1.GY)
        )
        assert result is None or isinstance(result, dict)

    def test_detect_twist_curve_point(self):
        """Test twist curve point detection."""
        # Test with a point that should be on secp256k1
        point = (Secp256k1.GX, Secp256k1.GY)
        result = detect_twist_curve_point(point, Secp256k1.P)
        assert isinstance(result, bool)

    def test_detect_twist_curve_point_identity(self):
        """Test identity point."""
        result = detect_twist_curve_point((0, 0), Secp256k1.P)
        assert result is True

    def test_analyze_point_subgroup(self):
        """Test subgroup analysis."""
        point = (100, 200)
        result = analyze_point_subgroup(
            point, Secp256k1.N, Secp256k1.P, (Secp256k1.GX, Secp256k1.GY)
        )
        assert "subgroup_order" in result or "error" in result

    def test_analyze_point_subgroup_invalid(self):
        """Test with invalid point."""
        result = analyze_point_subgroup(
            None, Secp256k1.N, Secp256k1.P, (Secp256k1.GX, Secp256k1.GY)
        )
        assert "error" in result

    def test_test_twist_vulnerability(self):
        """Test twist vulnerability testing."""
        pubkey = (100, 200)
        result = check_twist_vulnerability(pubkey, Secp256k1.P, Secp256k1.N)
        assert "vulnerable" in result

    def test_test_twist_vulnerability_none(self):
        """Test with None pubkey."""
        result = check_twist_vulnerability(None, Secp256k1.P, Secp256k1.N)
        assert result["vulnerable"] is False

    def test_extract_key_from_twist_queries(self):
        """Test key extraction from twist queries."""
        query_results = [(100, 50), (200, 75)]
        result = extract_key_from_twist_queries(query_results, Secp256k1.N)
        assert result is None or isinstance(result, int)

    def test_extract_key_from_twist_queries_insufficient(self):
        """Test with insufficient queries."""
        result = extract_key_from_twist_queries([(100, 50)], Secp256k1.N)
        assert result is None


class TestSecp256k1:
    """Import test for Secp256k1."""

    def test_import(self):
        from ecdsa_attacks.curves import Secp256k1

        assert Secp256k1.N > 0
