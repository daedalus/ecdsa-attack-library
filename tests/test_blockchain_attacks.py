import pytest
from ecdsa_attacks.blockchain_attacks import (
    analyze_eth_replay_protection,
    detect_bip32_derivation_attack,
    analyze_bip39_seed_weakness,
    detect_unspent_transaction_attack,
    analyze_segwit_vulnerability,
    detect_lightning_network_attack,
    analyze_cosmos_sdk_transaction,
    detect_erc20_approve_zeroworkaround,
    analyze_crosschain_signature,
    recommend_blockchain_fixes,
)
from ecdsa_attacks.curves import Secp256k1


class TestBlockchainAttacks:
    """Tests for blockchain-specific attacks."""

    def test_analyze_eth_replay_protection(self):
        """Test Ethereum replay protection."""
        sigs = [{"r": 100}, {"r": 200}]
        result = analyze_eth_replay_protection(sigs, [1, 1])
        assert result["total_signatures"] == 2

    def test_detect_bip32_derivation_attack(self):
        """Test BIP-32 derivation attack detection."""
        G = (Secp256k1.GX, Secp256k1.GY)
        result = detect_bip32_derivation_attack(
            G, (G[0] * 2 % Secp256k1.P, G[1] * 2 % Secp256k1.P), G, Secp256k1.P
        )
        assert result is not None

    def test_analyze_bip39_seed_weakness(self):
        """Test BIP-39 seed weakness analysis."""
        result = analyze_bip39_seed_weakness(128, "test")
        assert result["entropy_strength"] == "weak"

    def test_analyze_bip39_seed_weakness_strong(self):
        """Test strong entropy."""
        result = analyze_bip39_seed_weakness(256, "test")
        assert result["entropy_strength"] == "strong"

    def test_detect_unspent_transaction_attack(self):
        """Test UTXO attack detection."""
        utxos = [{"pubkey": (100, 200)}, {"pubkey": (100, 200)}]
        result = detect_unspent_transaction_attack(utxos, (100, 200))
        assert result["pubkey_matches"] == 2

    def test_analyze_segwit_vulnerability(self):
        """Test SegWit vulnerability."""
        prog = bytes([0x00] * 20)
        result = analyze_segwit_vulnerability(prog, 0)
        assert "address_type" in result

    def test_detect_lightning_network_attack(self):
        """Test Lightning Network attack detection."""
        state = {"channel_id": "123", "htlcs": [], "is_announced": True}
        sigs = [{"r": 100}, {"r": 100}]
        result = detect_lightning_network_attack(state, sigs)
        assert "warnings" in result

    def test_analyze_cosmos_sdk_transaction(self):
        """Test Cosmos SDK transaction analysis."""
        msgs = [{"type": "cosmos-sdk/MsgSend", "to_address": "recipient"}]
        result = analyze_cosmos_sdk_transaction(msgs, "granter", ["signer1"])
        assert result["msg_count"] == 1

    def test_detect_erc20_approve_zeroworkaround(self):
        """Test ERC-20 approve attack detection."""
        state = {"allowances": {"owner": {"spender": 0}}}
        approve = {"owner": "owner", "spender": "spender", "allowance": 100}
        result = detect_erc20_approve_zeroworkaround(state, approve)
        assert result["attack_possible"] is True

    def test_analyze_crosschain_signature(self):
        """Test cross-chain signature analysis."""
        sigs = [{"r": 100}, {"r": 200}]
        chains = [1, 56]
        result = analyze_crosschain_signature(sigs, chains)
        assert result["chain_count"] == 2

    def test_recommend_blockchain_fixes(self):
        """Test blockchain fix recommendations."""
        result = recommend_blockchain_fixes()
        assert "ethereum" in result
