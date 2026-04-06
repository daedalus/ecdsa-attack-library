from __future__ import annotations

ETH_CHAIN_IDS = {
    1: "ethereum",
    5: "goerli",
    11155111: "sepolia",
    56: "bsc",
    137: "polygon",
    42161: "arbitrum",
    10: "optimism",
    8453: "base",
    43114: "avalanche",
}

BTC_ADDRESS_FORMATS = {
    "legacy": "1...",
    "segwit": "3...",
    "native_segwit": "bc1...",
}


def analyze_eth_replay_protection(signatures: list[dict], chain_ids: list[int]) -> dict:
    """Analyze Ethereum-style replay protection.

    Args:
        signatures: List of transaction signatures.
        chain_ids: Chain IDs for each signature.

    Returns:
        Replay protection analysis.

    Example:
        >>> result = analyze_eth_replay_protection(sigs, [1, 1])
    """
    results = {
        "total_signatures": len(signatures),
        "chain_ids_found": set(chain_ids),
        "eip155_compliant": True,
        "vulnerable": [],
    }

    for i, (sig, chain_id) in enumerate(zip(signatures, chain_ids)):
        has_chain_id = sig.get("chain_id") is not None
        has_eth_sign_typ = sig.get("sign_typ") == "eip155"

        if not (has_chain_id or has_eth_sign_typ):
            results["eip155_compliant"] = False
            results["vulnerable"].append(i)

    results["chain_ids_found"] = list(results["chain_ids_found"])

    return results


def detect_bip32_derivation_attack(
    parent_pubkey: tuple[int, int],
    child_pubkey: tuple[int, int],
    G: tuple[int, int],
    p: int,
) -> dict | None:
    """Detect potential BIP-32 derivation attack.

    Args:
        parent_pubkey: Parent public key.
        child_pubkey: Child public key.
        G: Generator point.
        p: Field prime.

    Returns:
        Attack analysis or None.

    Example:
        >>> result = detect_bip32_derivation_attack(parent, child, G, p)
    """

    child_x = child_pubkey[0]
    parent_x = parent_pubkey[0]

    if child_x == parent_x:
        return None

    hardened_indicators = [child_x == parent_x, (child_x - parent_x) % p == 0]

    if any(hardened_indicators):
        return {
            "attack_type": "derivation_leak",
            "hardened_detected": True,
            "child_pubkey_x": child_x,
            "parent_pubkey_x": parent_x,
        }

    return {
        "attack_type": "none",
        "derivation_path": "non-hardened",
        "note": "Public derivation is expected for non-hardened paths",
    }


def analyze_bip39_seed_weakness(entropy_bits: int, passphrase: str) -> dict:
    """Analyze BIP-39 seed generation weaknesses.

    Args:
        entropy_bits: Entropy bits (typically 128, 256).
        passphrase: Optional passphrase.

    Returns:
        Weakness analysis.

    Example:
        >>> result = analyze_bip39_seed_weakness(128, "mypass")
    """
    results = {
        "entropy_bits": entropy_bits,
        "passphrase_used": len(passphrase) > 0,
        "entropy_strength": "strong" if entropy_bits >= 256 else "weak",
        "brute_force_seconds": 2 ** (entropy_bits - 29)
        if entropy_bits < 256
        else "centuries",
    }

    if entropy_bits < 256:
        results["recommendation"] = "Use 256-bit entropy for Bitcoin standards"
    else:
        results["recommendation"] = "Entropy is adequate"

    if passphrase:
        results["passphrase_security"] = "strong" if len(passphrase) >= 16 else "weak"

    return results


def detect_unspent_transaction_attack(
    utxo_list: list[dict], signing_pubkey: tuple[int, int]
) -> dict:
    """Analyze unspent transaction vulnerabilities.

    Args:
        utxo_list: List of UTXOs.
        signing_pubkey: Signing public key.

    Returns:
        Attack detection results.

    Example:
        >>> result = detect_unspent_transaction_attack(utxos, pubkey)
    """
    results = {
        "total_utxos": len(utxo_list),
        "pubkey_matches": 0,
        "single_sig_warnings": [],
        "recommended_p2sh_wrapped": False,
    }

    for utxo in utxo_list:
        if utxo.get("pubkey") == signing_pubkey:
            results["pubkey_matches"] += 1

    if results["pubkey_matches"] > 0 and len(utxo_list) == 1:
        results["single_sig_warnings"].append(
            "Single UTXO with direct public key - consider P2PKH wrapping"
        )

    if results["pubkey_matches"] > 1:
        results["recommended_p2sh_wrapped"] = True

    return results


def analyze_segwit_vulnerability(witness_program: bytes, version: int) -> dict:
    """Analyze SegWit transaction vulnerabilities.

    Args:
        witness_program: Witness program bytes.
        version: SegWit version (0, 1, etc).

    Returns:
        Vulnerability analysis.

    Example:
        >>> result = analyze_segwit_vulnerability(prog, 0)
    """
    results = {
        "version": version,
        "program_length": len(witness_program),
        "valid": True,
        "issues": [],
    }

    if version == 0:
        if len(witness_program) == 20:
            results["address_type"] = "P2SH-P2WPKH"
        elif len(witness_program) == 32:
            results["address_type"] = "P2WSH"
        else:
            results["valid"] = False
            results["issues"].append("Invalid length for v0")

    if len(witness_program) < 20:
        results["issues"].append("Too short - potential bugs")

    return results


def detect_lightning_network_attack(
    channel_state: dict, signatures: list[dict]
) -> dict:
    """Analyze Lightning Network channel vulnerabilities.

    Args:
        channel_state: Channel state data.
        signatures: Commitment transaction signatures.

    Returns:
        Attack detection.

    Example:
        >>> result = detect_lightning_network_attack(state, sigs)
    """
    results = {
        "channel_id": channel_state.get("channel_id"),
        "has_htlc": len(channel_state.get("htlcs", [])) > 0,
        "revocation_possible": False,
        "warnings": [],
    }

    if len(signatures) > 1:
        if signatures[0].get("r") == signatures[1].get("r"):
            results["warnings"].append("Nonce reuse detected")
            results["revocation_possible"] = True

    if channel_state.get("is_announced"):
        results["warnings"].append("Channel is publicly announced")

    return results


def analyze_cosmos_sdk_transaction(
    msgs: list[dict], fee_granter: str | None, signers: list[str]
) -> dict:
    """Analyze Cosmos SDK transaction vulnerabilities.

    Args:
        msgs: Transaction messages.
        fee_granter: Fee granter address.
        signers: List of signers.

    Returns:
        Security analysis.

    Example:
        >>> result = analyze_cosmos_sdk_transaction(msgs, granter, signers)
    """
    results = {
        "msg_count": len(msgs),
        "fee_payer": fee_granter,
        "signer_count": len(signers),
        "single_signer": len(signers) == 1,
        "vulnerabilities": [],
    }

    for i, msg in enumerate(msgs):
        msg_type = msg.get("type", "")

        if msg_type == "cosmos-sdk/MsgSend":
            if msg.get("to_address") == fee_granter:
                results["vulnerabilities"].append(
                    {"msg_index": i, "issue": "Fee collector equals recipient"}
                )

    if fee_granter and fee_granter not in signers:
        results["vulnerabilities"].append({"issue": "Fee granter is not a signer"})

    return results


def detect_erc20_approve_zeroworkaround(
    contract_state: dict, approve_call: dict
) -> dict:
    """Detect ERC-20 approve() zero allowance workaround attack.

    Args:
        contract_state: Current contract state.
        approve_call: Approve function call.

    Returns:
        Attack detection.

    Example:
        >>> result = detect_erc20_approve_zeroworkaround(state, approve)
    """
    owner = approve_call.get("owner")
    spender = approve_call.get("spender")
    current_allowance = (
        contract_state.get("allowances", {}).get(owner, {}).get(spender, 0)
    )

    results = {
        "owner": owner,
        "spender": spender,
        "current_allowance": current_allowance,
        "attack_possible": False,
    }

    if current_allowance == 0 and approve_call.get("allowance") > 0:
        results["attack_possible"] = True
        results["note"] = "Zero-to-nonce allowance can be front-run"

    return results


def analyze_crosschain_signature(
    signatures: list[dict], chain_identifiers: list[int]
) -> dict:
    """Analyze cross-chain signature vulnerabilities.

    Args:
        signatures: Signatures from different chains.
        chain_identifiers: Chain IDs for each signature.

    Returns:
        Cross-chain analysis.

    Example:
        >>> result = analyze_crosschain_signature(sigs, [1, 56])
    """
    results = {
        "chain_count": len(set(chain_identifiers)),
        "chains": list(set(chain_identifiers)),
        "same_nonce_used": False,
        "protection_level": "unknown",
    }

    r_values = []
    for sig in signatures:
        r = sig.get("r")
        if r is not None:
            r_values.append((r, chain_identifiers[r_values.__len__()]))

    unique_r_per_chain = {}
    for r, chain_id in r_values:
        if chain_id not in unique_r_per_chain:
            unique_r_per_chain[chain_id] = set()
        unique_r_per_chain[chain_id].add(r)

    for chain_id, r_set in unique_r_per_chain.items():
        if len(r_set) < len([c for c in chain_identifiers if c == chain_id]):
            results["same_nonce_used"] = True
            break

    if results["chain_count"] == len(signatures):
        results["protection_level"] = "chain-specific"
    elif results["same_nonce_used"]:
        results["protection_level"] = "none"
    else:
        results["protection_level"] = "weak"

    return results


def recommend_blockchain_fixes() -> dict:
    """Recommend fixes for blockchain-specific vulnerabilities.

    Returns:
        Fix recommendations.

    Example:
        >>> recs = recommend_blockchain_fixes()
    """
    return {
        "ethereum": [
            "Use EIP-155 replay protection",
            "Include chain ID in signature domain",
            "Use EIP-191 signed data standard",
        ],
        "bitcoin": [
            "Use BIP-62 malleability fix",
            "Prefer SegWit addresses",
            "Use RBF for replaceability",
        ],
        "lightning": [
            "Use secure HTLC expiry",
            "Implement revocation secrets",
            "Monitor channel state",
        ],
        "cosmos": [
            "Include chain ID in sign bytes",
            "Validate fee granter is signer",
            "Use multi-sig for high value",
        ],
        "general": [
            "Never reuse nonces",
            "Use deterministic nonce (RFC 6979)",
            "Implement proper key derivation",
        ],
    }
