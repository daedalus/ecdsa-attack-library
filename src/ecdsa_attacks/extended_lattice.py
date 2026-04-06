from __future__ import annotations


def hidden_number_problem_extended(
    signatures: list[dict], n: int, bits_leaked_per_nonce: int
) -> dict | None:
    """Extended HNP analysis with variable leak per nonce.

    Args:
        signatures: List of signatures with partial nonce info.
        n: Curve order.
        bits_leaked_per_nonce: Bits known per nonce (varies).

    Returns:
        Extended HNP analysis.

    Example:
        >>> result = hidden_number_problem_extended(sigs, n, 8)
    """
    results = {
        "signatures_count": len(signatures),
        "bits_leaked": bits_leaked_per_nonce,
        "attack_feasibility": "unknown",
    }

    needed_sigs = estimate_hnp_complexity(bits_leaked_per_nonce)

    if len(signatures) >= needed_sigs:
        results["attack_feasibility"] = "feasible"
        results["confidence"] = (
            "high" if len(signatures) >= needed_sigs * 2 else "medium"
        )
    else:
        results["attack_feasibility"] = "infeasible"
        results["confidence"] = "low"

    results["signatures_needed"] = needed_sigs

    return results


def estimate_hnp_complexity(bits_known: int) -> int:
    """Estimate signatures needed for HNP based on bits known.

    Args:
        bits_known: Number of bits known per nonce.

    Returns:
        Estimated signatures needed.

    Example:
        >>> needed = estimate_hnp_complexity(8)
    """
    if bits_known >= 128:
        return 4
    elif bits_known >= 32:
        return 15
    elif bits_known >= 16:
        return 30
    elif bits_known >= 8:
        return 70
    elif bits_known >= 4:
        return 200
    elif bits_known >= 2:
        return 500
    else:
        return 1000


def hidden_number_with_known_lsb(
    signatures: list[dict], n: int, lsb_bits: int
) -> dict | None:
    """HNP with known LSBs instead of MSBs.

    Args:
        signatures: List of signatures.
        n: Curve order.
        lsb_bits: Number of known LSB bits.

    Returns:
        Analysis results.

    Example:
        >>> result = hidden_number_with_known_lsb(sigs, n, 8)
    """
    results = {"bit_type": "LSB", "bits_known": lsb_bits, "attack_type": "HNP_LSB"}

    needed_sigs = estimate_hnp_complexity(lsb_bits)
    results["signatures_needed"] = needed_sigs
    results["feasible"] = len(signatures) >= needed_sigs

    return results


def modulus_based_lattice_attack(
    signatures: list[dict], n: int, modulus_size: int
) -> dict:
    """Attack using modulus structure in HNP.

    Args:
        signatures: Signatures.
        n: Curve order.
        modulus_size: Size of modulus (typically 256 for secp256k1).

    Returns:
        Attack analysis.

    Example:
        >>> result = modulus_based_lattice_attack(sigs, n, 256)
    """
    results = {
        "modulus_size": modulus_size,
        "n_bit_length": n.bit_length(),
        "attack_type": "modulus_based",
    }

    if modulus_size <= n.bit_length():
        results["feasibility"] = "standard"
    else:
        results["feasibility"] = "reduced_complexity"

    results["lattice_dimension"] = len(signatures) + 2

    return results


def adaptive_lattice_attack(
    signatures: list[dict], n: int, initial_bits: int, iterations: int = 10
) -> dict:
    """Adaptive lattice attack with increasing bits known.

    Args:
        signatures: Available signatures.
        n: Curve order.
        initial_bits: Starting bits known.
        iterations: Number of adaptation steps.

    Returns:
        Adaptive analysis.

    Example:
        >>> result = adaptive_lattice_attack(sigs, n, 2, 5)
    """
    results = {"iterations": iterations, "stages": [], "final_feasibility": "unknown"}

    current_bits = initial_bits

    for i in range(iterations):
        needed = estimate_hnp_complexity(current_bits)
        available = len(signatures)

        stage_result = {
            "stage": i,
            "bits_known": current_bits,
            "signatures_available": available,
            "signatures_needed": needed,
            "stage_feasible": available >= needed,
        }

        results["stages"].append(stage_result)

        if available >= needed:
            results["final_feasibility"] = "achievable"
            break
        else:
            current_bits = min(current_bits + 2, 128)

    return results


def parallel_lattice_attack(
    signature_sets: list[list[dict]], n: int, bits_per_set: list[int]
) -> dict:
    """Parallel lattice attack across multiple signature sets.

    Args:
        signature_sets: Multiple sets of signatures.
        n: Curve order.
        bits_per_set: Bits known per set.

    Returns:
        Parallel analysis.

    Example:
        >>> result = parallel_lattice_attack([sigs1, sigs2], n, [4, 8])
    """
    results = {
        "set_count": len(signature_sets),
        "set_analyses": [],
        "combined_attack": False,
    }

    for i, (sigs, bits) in enumerate(zip(signature_sets, bits_per_set)):
        needed = estimate_hnp_complexity(bits)
        set_analysis = {
            "set_index": i,
            "signatures": len(sigs),
            "bits_known": bits,
            "feasible": len(sigs) >= needed,
        }
        results["set_analyses"].append(set_analysis)

    feasible_sets = sum(1 for sa in results["set_analyses"] if sa["feasible"])

    if feasible_sets >= 2:
        results["combined_attack"] = True

    return results


def sliding_window_lattice_attack(
    signatures: list[dict], n: int, window_size: int, step_size: int
) -> dict:
    """Sliding window lattice attack analysis.

    Args:
        signatures: All signatures.
        n: Curve order.
        window_size: Size of each lattice window.
        step_size: Step between windows.

    Returns:
        Sliding window analysis.

    Example:
        >>> result = sliding_window_lattice_attack(sigs, n, 10, 5)
    """
    results = {
        "total_signatures": len(signatures),
        "window_size": window_size,
        "step_size": step_size,
        "windows": [],
    }

    num_windows = max(1, (len(signatures) - window_size) // step_size + 1)

    for i in range(num_windows):
        start = i * step_size
        end = start + window_size
        window_sigs = signatures[start:end]

        results["windows"].append(
            {
                "index": i,
                "start": start,
                "end": end,
                "signature_count": len(window_sigs),
            }
        )

    return results


def lattice_reduction_analysis(dimension: int, target_bit_security: int = 128) -> dict:
    """Analyze lattice reduction requirements.

    Args:
        dimension: Lattice dimension.
        target_bit_security: Target security level in bits.

    Returns:
        Reduction analysis.

    Example:
        >>> result = lattice_reduction_analysis(100, 128)
    """
    results = {
        "dimension": dimension,
        "target_security": target_bit_security,
        "reduction_method": "BKZ",
        "block_size": 20,
    }

    if dimension > 200:
        results["reduction_method"] = "BKZ-40+"
        results["estimated_time_hours"] = dimension**2 / 100
    elif dimension > 100:
        results["reduction_method"] = "BKZ-30"
        results["estimated_time_hours"] = dimension / 10
    else:
        results["reduction_method"] = "LLL"
        results["estimated_time_hours"] = dimension / 50

    return results


def blind_lattice_attack(
    signatures: list[dict], n: int, confidence: float = 0.95
) -> dict:
    """Blind lattice attack when nothing is known about nonce.

    Args:
        signatures: Signatures with unknown nonce structure.
        n: Curve order.
        confidence: Desired confidence level.

    Returns:
        Blind attack analysis.

    Example:
        >>> result = blind_lattice_attack(sigs, n, 0.99)
    """
    results = {
        "confidence_required": confidence,
        "attack_type": "blind_hnp",
        "prerequisites": [],
    }

    if len(signatures) < 1000:
        results["prerequisites"].append("Need many signatures (>1000)")
        results["feasibility"] = "low"
    else:
        results["prerequisites"].append("High-bit leaked nonce variants")
        results["feasibility"] = "medium"

    results["notes"] = [
        "Blind HNP requires partial nonce information",
        "Pure blind attack only works with additional oracle",
    ]

    return results


def combined_lattice_attack(signatures: list[dict], partial_info: dict, n: int) -> dict:
    """Combined lattice attack with multiple partial info sources.

    Args:
        signatures: ECDSA signatures.
        partial_info: Dictionary of partial information.
        n: Curve order.

    Returns:
        Combined analysis.

    Example:
        >>> info = {"timing": 4, "cache": 2, "biased": 8}
        >>> result = combined_lattice_attack(sigs, info, n)
    """
    results = {
        "info_sources": list(partial_info.keys()),
        "individual_assessments": {},
        "combined_attack": False,
    }

    total_bits = 0

    for source, bits in partial_info.items():
        needed = estimate_hnp_complexity(bits)
        sigs_needed = needed

        assessment = {
            "source": source,
            "bits_known": bits,
            "signatures_needed": sigs_needed,
            "feasible": len(signatures) >= sigs_needed,
        }
        results["individual_assessments"][source] = assessment
        total_bits += bits

    results["total_bits"] = total_bits

    if total_bits >= 4:
        results["combined_attack"] = True

    return results


def recommend_lattice_defenses() -> dict:
    """Recommend defenses against lattice attacks.

    Returns:
        Defense recommendations.

    Example:
        >>> recs = recommend_lattice_defenses()
    """
    return {
        "nonce_generation": [
            "Use full 256-bit random nonce",
            "Never use biased nonces",
            "Use RFC 6979 deterministic nonce",
        ],
        "implementation": [
            "Constant-time scalar multiplication",
            "Avoid timing side-channels",
            "Use Montgomery ladder",
        ],
        "protocol": [
            "Include context in signed message",
            "Use chain-specific domain separators",
            "Never sign predictable messages",
        ],
        "monitoring": [
            "Monitor for nonce reuse patterns",
            "Detect biased nonce signatures",
            "Alert on lattice attack signatures",
        ],
    }
