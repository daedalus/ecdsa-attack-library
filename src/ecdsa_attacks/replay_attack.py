from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass
class SignatureMetadata:
    """Metadata for replay detection."""

    signature: tuple[int, int]
    message_hash: int
    timestamp: int | None = None
    chain_id: int | None = None
    nonce: int | None = None
    sequence: int | None = None


def detect_replay_attack(
    signatures: list[SignatureMetadata], current_chain_id: int | None = None
) -> dict:
    """Detect potential signature replay attacks.

    Args:
        signatures: Historical signatures with metadata.
        current_chain_id: Current chain ID for EIP-155 checking.

    Returns:
        Replay detection results.

    Example:
        >>> sigs = [SignatureMetadata(sig, h, timestamp=1234567890)]
        >>> results = detect_replay_attack(sigs, chain_id=1)
    """
    results = {
        "total_signatures": len(signatures),
        "potential_replays": [],
        "chain_id_mismatches": [],
        "unique_messages": set(),
        "duplicate_messages": [],
    }

    message_hashes = []

    for i, sig in enumerate(signatures):
        msg_hash = sig.message_hash
        message_hashes.append(msg_hash)
        results["unique_messages"].add(msg_hash)

        if sig.timestamp:
            results["duplicate_messages"].append(
                {"index": i, "message_hash": msg_hash, "timestamp": sig.timestamp}
            )

        if sig.chain_id is not None and current_chain_id is not None:
            if sig.chain_id != current_chain_id:
                results["chain_id_mismatches"].append(
                    {
                        "index": i,
                        "sig_chain_id": sig.chain_id,
                        "current_chain_id": current_chain_id,
                    }
                )

    results["unique_messages"] = len(results["unique_messages"])
    results["replay_risk"] = results["unique_messages"] < len(signatures)

    return results


def check_eip155_compliance(signatures: list[dict], chain_ids: list[int]) -> dict:
    """Check EIP-155 replay protection compliance.

    EIP-155 prevents replay attacks by including chain_id in the signed
    message hash.

    Args:
        signatures: List of signatures.
        chain_ids: List of chain IDs for each signature.

    Returns:
        Compliance results.

    Example:
        >>> results = check_eip155_compliance(sigs, [1, 1, 1])
    """
    if len(signatures) != len(chain_ids):
        return {"error": "Signature and chain ID count mismatch"}

    results = {
        "total": len(signatures),
        "eip155_compliant": 0,
        "non_compliant": [],
        "chain_ids": set(),
    }

    for i, (sig, chain_id) in enumerate(zip(signatures, chain_ids)):
        results["chain_ids"].add(chain_id)

        has_chain_id = "chain_id" in sig or "chain" in sig

        if has_chain_id:
            results["eip155_compliant"] += 1
        else:
            results["non_compliant"].append(
                {
                    "index": i,
                    "chain_id_used": chain_id,
                    "issue": "No chain ID in signed message",
                }
            )

    results["chain_ids"] = list(results["chain_ids"])

    return results


def estimate_replay_window(
    signatures: list[SignatureMetadata], current_time: int | None = None
) -> dict:
    """Estimate the time window for replay attacks.

    Args:
        signatures: Signatures to analyze.
        current_time: Current Unix timestamp.

    Returns:
        Window analysis.

    Example:
        >>> analysis = estimate_replay_window(sigs, int(time.time()))
    """
    if current_time is None:
        current_time = int(time.time())

    timestamps = [sig.timestamp for sig in signatures if sig.timestamp]

    if not timestamps:
        return {
            "has_timestamps": False,
            "recommendation": "Add timestamps to signatures",
        }

    min_ts = min(timestamps)
    max_ts = max(timestamps)

    return {
        "has_timestamps": True,
        "oldest_signature": min_ts,
        "newest_signature": max_ts,
        "window_seconds": max_ts - min_ts,
        "current_time": current_time,
        "age_of_signatures": current_time - max_ts,
        "replay_window_hours": (max_ts - min_ts) / 3600,
    }


def generate_replay_protected_message(
    message_hash: int, chain_id: int, nonce: int, chain: str = "ethereum"
) -> int:
    """Generate EIP-155 style replay-protected message hash.

    Args:
        message_hash: Original message hash.
        chain_id: Chain identifier.
        nonce: Transaction nonce.
        chain: Chain name.

    Returns:
        Protected message hash.

    Example:
        >>> protected = generate_replay_protected_message(h, 1, 0)
    """
    protected = (message_hash << 32) | (chain_id << 16) | nonce
    return protected


def check_nonce_uniqueness(signatures: list[dict], address: str) -> dict:
    """Check if nonces are unique (prevents certain replay attacks).

    Args:
        signatures: List of signatures with nonces.
        address: Signing address.

    Returns:
        Nonce analysis.

    Example:
        >>> analysis = check_nonce_uniqueness(sigs, "0x...")
    """
    results = {
        "address": address,
        "total_signatures": len(signatures),
        "nonces": [],
        "duplicate_nonces": [],
    }

    nonce_values = []

    for sig in signatures:
        nonce = sig.get("nonce")
        if nonce is not None:
            nonce_values.append(nonce)
            results["nonces"].append(nonce)

    seen = set()
    for nonce in nonce_values:
        if nonce in seen:
            results["duplicate_nonces"].append(nonce)
        seen.add(nonce)

    results["unique_nonce_count"] = len(seen)
    results["has_gaps"] = len(seen) != len(signatures)

    return results


def validate_sequence_numbers(
    signatures: list[dict], expected_sequence_start: int = 0
) -> dict:
    """Validate sequence numbers for replay protection.

    Args:
        signatures: Signatures with sequence numbers.
        expected_sequence_start: Expected starting sequence.

    Returns:
        Validation results.

    Example:
        >>> results = validate_sequence_numbers(sigs, start=0)
    """
    sequences = []

    for sig in signatures:
        seq = sig.get("sequence")
        if seq is not None:
            sequences.append(seq)

    if not sequences:
        return {
            "has_sequences": False,
            "recommendation": "Add sequence numbers to prevent replay",
        }

    results = {
        "has_sequences": True,
        "total": len(sequences),
        "unique_sequences": len(set(sequences)),
        "is_continuous": sorted(sequences)
        == list(
            range(expected_sequence_start, expected_sequence_start + len(sequences))
        ),
    }

    return results


def simulate_replay_attack(
    historical_sig: SignatureMetadata, target_chain_id: int, target_nonce: int
) -> dict:
    """Simulate a potential replay attack.

    Args:
        historical_sig: Historical signature.
        target_chain_id: Target chain ID.
        target_nonce: Target nonce.

    Returns:
        Attack simulation results.

    Example:
        >>> sim = simulate_replay_attack(hist_sig, chain_id=1, nonce=0)
    """
    results = {"replay_possible": True, "checks": {}}

    results["checks"]["chain_id_match"] = (
        historical_sig.chain_id is None or historical_sig.chain_id == target_chain_id
    )

    results["checks"]["nonce_reuse"] = (
        historical_sig.nonce is not None and historical_sig.nonce == target_nonce
    )

    results["checks"]["timestamp_valid"] = True
    if historical_sig.timestamp:
        age = int(time.time()) - historical_sig.timestamp
        results["checks"]["timestamp_valid"] = age < 365 * 24 * 3600

    results["replay_possible"] = all(results["checks"].values())

    return results


def recommend_replay_protection() -> dict:
    """Recommend replay protection mechanisms.

    Returns:
        Protection recommendations.

    Example:
        >>> recs = recommend_replay_protection()
    """
    return {
        "mechanisms": [
            {
                "name": "EIP-155 Chain ID",
                "description": "Include chain ID in signed message",
                "chains": ["Ethereum", "Ethereum Classic", "EVM chains"],
            },
            {
                "name": "Nonce",
                "description": "Unique incrementing nonce per signer",
                "chains": ["All blockchain types"],
            },
            {
                "name": "Sequence Numbers",
                "description": "Ordered sequence for multi-sig",
                "chains": ["Payment channels", "State channels"],
            },
            {
                "name": "Expiration Timestamp",
                "description": "Time-based signature validity",
                "chains": ["All"],
            },
            {
                "name": "Domain Separation",
                "description": "Context-specific signing domains",
                "chains": ["All"],
            },
        ],
        "best_practice": "Combine EIP-155 + nonce for best protection",
    }
