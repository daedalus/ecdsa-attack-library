import pytest
from ecdsa_attacks.advanced_side_channel import (
    simple_power_analysis,
    differential_power_analysis,
    template_attack,
    electromagnetic_analysis,
    timing_attack_analysis,
    cache_attack_analysis,
    detect_protected_implementation,
    recommend_countermeasures,
    analyze_trace_correlation,
    PowerTrace,
)


class TestAdvancedSideChannel:
    """Tests for advanced side-channel attacks."""

    def test_simple_power_analysis_basic(self):
        """Test SPA basic analysis."""
        trace = PowerTrace(samples=[1.0, 2.0, 1.5, 2.5, 1.0], metadata={})
        result = simple_power_analysis(trace)
        assert "trace_length" in result
        assert result["trace_length"] == 5

    def test_simple_power_analysis_empty(self):
        """Test with empty trace."""
        trace = PowerTrace(samples=[], metadata={})
        result = simple_power_analysis(trace)
        assert "error" in result

    def test_simple_power_analysis_pattern(self):
        """Test pattern detection."""
        samples = [1.0] * 50 + [2.0] * 50
        trace = PowerTrace(samples=samples, metadata={})
        result = simple_power_analysis(trace)
        assert "pattern_detected" in result

    def test_differential_power_analysis_feasible(self):
        """Test DPA with sufficient traces."""
        traces = [PowerTrace(samples=[1.0, 2.0] * 10, metadata={}) for _ in range(100)]
        result = differential_power_analysis(traces)
        assert result["trace_count"] == 100
        assert result["feasible"] is True

    def test_differential_power_analysis_infeasible(self):
        """Test DPA with insufficient traces."""
        traces = [PowerTrace(samples=[1.0, 2.0], metadata={}) for _ in range(10)]
        result = differential_power_analysis(traces)
        assert result["confidence"] == "low"

    def test_template_attack_feasible(self):
        """Test template attack feasibility."""
        profile = [PowerTrace(samples=[1.0, 2.0] * 10, metadata={}) for _ in range(20)]
        attack = [PowerTrace(samples=[1.0, 2.0] * 10, metadata={}) for _ in range(5)]
        result = template_attack(profile, attack)
        assert result["attack_feasible"] is True

    def test_template_attack_infeasible(self):
        """Test template attack with insufficient traces."""
        profile = [PowerTrace(samples=[1.0], metadata={}) for _ in range(5)]
        attack = [PowerTrace(samples=[1.0], metadata={}) for _ in range(2)]
        result = template_attack(profile, attack)
        assert result["attack_feasible"] is False

    def test_electromagnetic_analysis(self):
        """Test EM analysis."""
        traces = [PowerTrace(samples=[1.0, 2.0], metadata={}) for _ in range(10)]
        result = electromagnetic_analysis(traces, "near")
        assert result["trace_count"] == 10

    def test_timing_attack_analysis_basic(self):
        """Test timing attack analysis."""
        timings = [
            0.001,
            0.002,
            0.0015,
            0.001,
            0.0025,
            0.001,
            0.001,
            0.002,
            0.001,
            0.0015,
        ]
        result = timing_attack_analysis(timings)
        assert result["samples"] == 10

    def test_timing_attack_analysis_insufficient(self):
        """Test with insufficient timing samples."""
        timings = [0.001, 0.002]
        result = timing_attack_analysis(timings)
        assert "error" in result

    def test_cache_attack_analysis(self):
        """Test cache attack analysis."""
        patterns = [[1, 2, 3], [1, 2, 4], [2, 3, 4]]
        result = cache_attack_analysis(patterns)
        assert result["patterns_count"] == 3

    def test_cache_attack_analysis_feasible(self):
        """Test cache attack feasibility."""
        patterns = [[1, 2, 3] for _ in range(10)]
        result = cache_attack_analysis(patterns)
        assert result["attack_feasible"] is True

    def test_detect_protected_implementation_libsecp256k1(self):
        """Test detection for libsecp256k1."""
        result = detect_protected_implementation("libsecp256k1")
        assert result["timing_resistant"] is True

    def test_detect_protected_implementation_unknown(self):
        """Test unknown implementation."""
        result = detect_protected_implementation("unknown_impl")
        assert result["timing_resistant"] == "unknown"

    def test_recommend_countermeasures(self):
        """Test countermeasure recommendations."""
        result = recommend_countermeasures()
        assert "scalar_multiplication" in result

    def test_analyze_trace_correlation(self):
        """Test trace correlation."""
        trace1 = [1.0, 2.0, 3.0, 4.0]
        trace2 = [1.0, 2.0, 3.0, 4.0]
        corr = analyze_trace_correlation(trace1, trace2)
        assert abs(corr - 1.0) < 0.001

    def test_analyze_trace_correlation_different_length(self):
        """Test with different lengths."""
        corr = analyze_trace_correlation([1.0, 2.0], [1.0, 2.0, 3.0])
        assert corr == 0.0

    def test_analyze_trace_correlation_opposite(self):
        """Test with opposite traces."""
        trace1 = [1.0, 2.0, 3.0, 4.0]
        trace2 = [4.0, 3.0, 2.0, 1.0]
        corr = analyze_trace_correlation(trace1, trace2)
        assert abs(corr - (-1.0)) < 0.001
