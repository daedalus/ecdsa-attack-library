# ecdsa-attack-library

Comprehensive ECDSA attack implementation library for security research, educational purposes, and cryptographic auditing.

[![PyPI](https://img.shields.io/pypi/v/ecdsa-attack-library.svg)](https://pypi.org/project/ecdsa-attack-library/)
[![Python](https://img.shields.io/pypi/pyversions/ecdsa-attack-library.svg)](https://pypi.org/project/ecdsa-attack-library/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

## Purpose

This library provides implementations of various ECDSA attack techniques for:
- Security research and vulnerability assessment
- Educational exploration of cryptographic vulnerabilities
- Cryptographic auditing and testing
- CTF challenge development

## Install

```bash
pip install ecdsa-attack-library
```

## Usage

### Nonce Reuse Attack

```python
from ecdsa_attacks import (
    recover_k_from_reuse,
    recover_private_key_from_nonce_reuse,
    detect_nonce_reuse,
    Secp256k1
)

# Given two signatures with the same nonce (same r value)
r = 0x...
s1 = 0x...
s2 = 0x...
h1 = 0x...  # message hash 1
h2 = 0x...  # message hash 2
n = Secp256k1.N

# Recover the nonce
k = recover_k_from_reuse(r, s1, s2, h1, h2, n)

# Recover the private key
d = recover_private_key_from_nonce_reuse(r, s1, k, h1, n)
```

### Lattice Attack (HNP)

```python
from ecdsa_attacks import HiddenNumberProblem, check_lattice_attack_feasibility
from ecdsa_attacks.curves import Secp256k1

# Check if attack is feasible
result = check_lattice_attack_feasibility(num_signatures=70, bits_known=8)
print(f"Attack feasible: {result['feasible']}")

# Build HNP lattice (requires fpylll)
hnp = HiddenNumberProblem(n, n, known_bits=8)
for sig in signatures:
    hnp.add_signature(sig.r, sig.s, sig.h, known_bits=8)
lattice = hnp.build_lattice()
```

### Implementation Checks

```python
from ecdsa_attacks import (
    check_malleability,
    check_signature_validity,
    analyze_implementation_vulnerabilities,
    Secp256k1
)

# Check for signature malleability
is_malleable = check_malleability(s, n)

# Comprehensive vulnerability analysis
results = analyze_implementation_vulnerabilities(signatures, pubkey, G, n, p)
```

## CLI

```bash
# Analyze signatures for vulnerabilities
ecdsa-attacks analyze signatures.json

# Test nonce reuse attack
ecdsa-attacks nonce-reuse r1:s1 r2:s2

# Run lattice attack
ecdsa-attacks lattice signatures.json --bits-known 8

# Check implementation vulnerabilities
ecdsa-attacks check pubkey.json signatures.json
```

## API

### Modules

- `nonce` - Nonce reuse attacks and detection
- `lattice` - Hidden Number Problem (HNP) lattice attacks
- `weak_rng` - Weak RNG detection and exploitation
- `implementation` - Implementation vulnerability checks
- `fault` - Fault injection attack helpers
- `side_channel` - Side-channel attack analysis
- `curves` - Curve parameter definitions (secp256k1, NIST)
- `signature` - Signature parsing and encoding

## Development

```bash
git clone https://github.com/darioclavijo/ecdsa-attack-library.git
cd ecdsa-attack-library
pip install -e ".[test]"

# Run tests
pytest

# Format
ruff format src/ tests/

# Lint
ruff check src/ tests/

# Type check
mypy src/
```

## Dependencies

- `gmpy2` - Fast big integer arithmetic (required)
- `fpylll` - Lattice reduction (optional, for HNP attacks)

## License

MIT License - See LICENSE file for details.

## Warning

This library is for educational and research purposes only. Do not use for attacking systems without explicit authorization.