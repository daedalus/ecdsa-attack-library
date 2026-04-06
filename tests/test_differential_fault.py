import pytest
from ecdsa_attacks.differential_fault import (
    detect_fault_signature,
    safe_error_attack,
    bellcore_attack,
    differential_fault_analysis,
    simulate_fault_injection,
    detect_fault_pattern,
    analyze_fault_distribution,
    estimate_fault_injection_success_rate,
    recommend_fault_protections,
    FaultSignature,
)
from ecdsa_attacks.curves import Secp256k1


class TestDifferentialFault:
    """Tests for differential fault analysis."""

    def test_detect_fault_signature_same(self):
        """Test with identical signatures."""
        correct = (100, 200)
        faulty = (100, 200)
        result = detect_fault_signature(correct, faulty, Secp256k1.N)
        assert result["fault_type"] == "no_fault"

    def test_detect_fault_signature_r_changed(self):
        """Test with changed r."""
        correct = (100, 200)
        faulty = (150, 200)
        result = detect_fault_signature(correct, faulty, Secp256k1.N)
        assert result["fault_type"] == "point_leak"
        assert result["leakage_severity"] == "critical"

    def test_detect_fault_signature_s_changed(self):
        """Test with changed s only."""
        correct = (100, 200)
        faulty = (100, 300)
        result = detect_fault_signature(correct, faulty, Secp256k1.N)
        assert result["fault_type"] == "nonce_leak"
        assert result["leakage_severity"] == "high"

    def test_safe_error_attack(self):
        """Test safe-error attack analysis."""
        sigs = [
            FaultSignature(r=100, s=200, message_hash=111, is_faulty=True),
            FaultSignature(r=100, s=300, message_hash=222, is_faulty=True),
        ]
        result = safe_error_attack(
            sigs, (100, 200), (Secp256k1.GX, Secp256k1.GY), Secp256k1.N, Secp256k1.P
        )
        assert result["faulty_count"] == 2

    def test_bellcore_attack(self):
        """Test Bellcore attack."""
        correct = (100, 200)
        faulty = (100, 300)
        pubkey = (Secp256k1.GX, Secp256k1.GY)
        result = bellcore_attack(
            correct, faulty, pubkey, (Secp256k1.GX, Secp256k1.GY), Secp256k1.N
        )
        assert result is None or isinstance(result, int)

    def test_differential_fault_analysis(self):
        """Test DFA analysis."""
        sigs = [
            {"r": 100, "s": 200},
            {"r": 100, "s": 300},
            {"r": 200, "s": 400},
        ]
        result = differential_fault_analysis(sigs, Secp256k1.N)
        assert result["signature_count"] == 3

    def test_detect_fault_pattern(self):
        """Test fault pattern detection."""
        sig = {"s": 100}
        result = detect_fault_pattern(sig, (50, 150))
        assert result["in_range"] is True
        assert result["fault_detected"] is False

    def test_detect_fault_pattern_zero(self):
        """Test zero s detection."""
        sig = {"s": 0}
        result = detect_fault_pattern(sig, (50, 150))
        assert result["fault_detected"] is True
        assert result["pattern"] == "zero_s"

    def test_detect_fault_pattern_out_of_range(self):
        """Test out of range detection."""
        sig = {"s": 200}
        result = detect_fault_pattern(sig, (50, 150))
        assert result["fault_detected"] is True

    def test_analyze_fault_distribution(self):
        """Test fault distribution analysis."""
        sigs = [
            FaultSignature(r=100, s=200, message_hash=111, is_faulty=False),
            FaultSignature(r=100, s=300, message_hash=222, is_faulty=True),
        ]
        result = analyze_fault_distribution(sigs, Secp256k1.N)
        assert result["total"] == 2
        assert result["faulty"] == 1

    def test_estimate_fault_injection_success_rate(self):
        """Test success rate estimation."""
        result = estimate_fault_injection_success_rate(100, 10)
        assert result["attempts"] == 100
        assert result["successful"] == 10

    def test_recommend_fault_protections(self):
        """Test fault protection recommendations."""
        result = recommend_fault_protections()
        assert "signature_verification" in result
        assert len(result["signature_verification"]) > 0


class TestSimulateFaultInjection:
    """Tests for fault injection simulation."""

    def test_simulate_fault_injection_bit_flip(self):
        """Test bit flip fault model."""
        result = simulate_fault_injection(
            0x12345678,
            "bit_flip",
            (Secp256k1.GX, Secp256k1.GY),
            Secp256k1.N,
            100,
            0xDEAD,
        )
        assert result is None or isinstance(result, tuple)

    def test_simulate_fault_injection_wrong_add(self):
        """Test wrong addition fault model."""
        result = simulate_fault_injection(
            0x12345678,
            "wrong_add",
            (Secp256k1.GX, Secp256k1.GY),
            Secp256k1.N,
            100,
            0xDEAD,
        )
        assert result is None or isinstance(result, tuple)

    def test_simulate_fault_injection_unknown_model(self):
        """Test unknown fault model."""
        result = simulate_fault_injection(
            0x12345678,
            "unknown",
            (Secp256k1.GX, Secp256k1.GY),
            Secp256k1.N,
            100,
            0xDEAD,
        )
        assert result is None
