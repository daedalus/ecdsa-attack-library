# SPEC.md — ecdsa-attack-library

## Purpose
A comprehensive Python library implementing various ECDSA attack techniques for security research, educational purposes, and cryptographic auditing. The library provides both attack implementations and utilities for testing vulnerability against ECDSA signatures.

## Scope

### In Scope
- Nonce-based attacks (reuse, biased, low-entropy, deterministic misuse)
- Lattice-based Hidden Number Problem (HNP) attacks
- Implementation vulnerability checks (invalid curve, malleability, edge cases)
- Weak RNG detection and exploitation
- Fault injection helpers
- Side-channel attack primitives
- Curve parameter utilities (secp256k1, NIST curves)
- Signature parsing and validation utilities

### Not In Scope
- Actual exploitation of live systems (library is for research/auditing only)
- Hardware fault injection implementation
- Production deployment recommendations
- Integration with specific blockchains or wallets

## Public API

### Core Modules

#### `ecdsa_attacks.nonce`
- `recover_private_key_from_nonce_reuse(r, s1, s2, h1, h2, n) -> int` - Recover private key from two signatures sharing same nonce
- `detect_nonce_reuse(signatures) -> list` - Detect nonce reuse in a collection of signatures
- `recover_k_from_reuse(r, s1, s2, h1, h2, n) -> int` - Recover the reused nonce value

#### `ecdsa_attacks.lattice`
- `HiddenNumberProblem` class - HNP solver for biased nonces
  - `add_signature(r, s, h, known_bits)` - Add signature with partial nonce knowledge
  - `solve() -> int` - Solve for private key via lattice reduction
- `build_hnp_lattice(signatures, known_bits, n) -> IntegerMatrix` - Build lattice from signatures

#### `ecdsa_attacks.weak_rng`
- `detect_time_seeded_nonce(r, R, G, n, time_range) -> list` - Detect time-seeded nonces
- `detect_duplicate_nonces(signatures) -> list` - Find duplicate nonces
- `recover_from_weak_rng(signature, G, n, entropy_source) -> int` - Attempt RNG-based recovery

#### `ecdsa_attacks.implementation`
- `check_invalid_curve(point, p, a, b, n) -> bool` - Detect invalid curve points
- `check_malleability(sig, n) -> bool` - Detect signature malleability
- `check_signature_validity(r, s, n) -> bool` - Basic signature validity checks
- `detect_raw_message_signing(sigs, pubkey, G, n) -> list` - Detect missing hash vulnerabilities

#### `ecdsa_attacks.fault`
- `fault_signature_delta(sig1, sig2, n) -> int` - Compute delta between faulty signatures
- `analyze_fault_patterns(signatures, pubkey, G, n) -> dict` - Analyze fault patterns

#### `ecdsa_attacks.side_channel`
- `timing_leak_detector(signature_times) -> dict` - Analyze timing patterns
- `estimate_hamming_weight_leak(signature_traces, n) -> int` - Estimate leaked bits

#### `ecdsa_attacks.curves`
- `Secp256k1` class - secp256k1 curve parameters and operations
- `NISTCurve` class - NIST curve family (P-256, P-384, etc.)
- `CurveRegistry` class - Lookup and manage curve parameters

#### `ecdsa_attacks.signature`
- `parse_der_signature(sig_bytes) -> tuple` - Parse DER-encoded signature
- `parse_composite_signature(sig_string) -> tuple` - Parse various signature formats
- `normalize_signature(r, s, n) -> tuple` - Normalize to low-S form
- `signature_to_der(r, s) -> bytes` - Encode signature as DER

### CLI Commands
- `ecdsa-attacks analyze <signature_file>` - Analyze signatures for vulnerabilities
- `ecdsa-attacks nonce-reuse <sig1> <sig2>` - Test nonce reuse attack
- `ecdsa-attacks lattice <signature_collection> --bits-known <t>` - Run HNP attack
- `ecdsa-attacks check <pubkey> <signatures>` - Check implementation vulnerabilities

## Data Formats

### Signature Input Format (JSON)
```json
{
  "r": "0x...",
  "s": "0x...",
  "message_hash": "0x...",
  "pubkey": "0x...",
  "timestamp": 1234567890
}
```

### Curve Parameters Format
```json
{
  "name": "secp256k1",
  "p": "0xFFFFFFFF...",
  "a": "0",
  "b": "7",
  "n": "0xFFFFFFFF...",
  "Gx": "0x...",
  "Gy": "0x..."
}
```

## Edge Cases
1. Signature with r=0 or s=0 - should be rejected by validation
2. Nonce reuse with identical messages - h1=h2 causes division by zero
3. Lattice with insufficient signatures for given bits known - should report unsolvable
4. Invalid curve points that lie on twist curves - subtle validation edge case
5. Signature malleability where s > n/2 - normalization edge case
6. Empty signature collection - should return empty results
7. Very large time range for time-seeded attack - performance warning
8. Nonce reuse where s1 == s2 - identical signature edge case

## Performance & Constraints
- Lattice attacks should handle up to 1000 signatures efficiently
- Time-seeded detection should limit search to reasonable ranges (< 1 year)
- All operations should be constant-time where applicable
- No external network calls - fully offline capable
- Memory efficient for large signature collections

## Dependencies
- fpylll (lattice reduction)
- cryptography (signature parsing)
- gmpy2 (big integer arithmetic)
- pytest (testing)
- hypothesis (property-based testing)