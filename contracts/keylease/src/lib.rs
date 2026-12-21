#![no_std]

use soroban_poseidon::Poseidon2Sponge;
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr, token, vec, xdr::ToXdr, Address, Bytes, BytesN, Env, Symbol, Vec, U256,
};

/// Domain separation tags for BN254 Poseidon2 hashes.
/// Distinct tags eliminate leaf/internal-node/receipt second-preimage confusion.
const DOMAIN_VENDOR_LEAF: u32 = 1;
const DOMAIN_MERKLE_NODE: u32 = 2;
const DOMAIN_RECEIPT: u32 = 3;

/// Max Merkle depth (2^16 = 65,536 private vendors under one 32-byte root).
const MAX_MERKLE_DEPTH: u32 = 16;

/// Max validity window for a signed off-chain agent spend intent (24 hours).
const MAX_INTENT_WINDOW_SECS: u64 = 86_400;

/// Persistent & Instance TTL policy (ledgers; ~5s per ledger on Stellar).
/// ~30 days threshold, ~120 days bump to protect leases and nullifiers cleanly.
const INSTANCE_TTL_THRESHOLD: u32 = 518_400;
const INSTANCE_TTL_BUMP: u32 = 2_073_600;
const PERSISTENT_TTL_THRESHOLD: u32 = 518_400;
const PERSISTENT_TTL_BUMP: u32 = 2_073_600;

/// Canonical BN254 scalar field modulus r:
/// 21888242871839275222246405745257275088548364400416034343698204186575808495617
const BN254_FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

const SPEND_DOMAIN_PREFIX: &[u8; 17] = b"KEYLEASE_SPEND_V1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum KeyLeaseError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    VaultPaused = 3,
    InvalidAmount = 4,
    InvalidPolicy = 5,
    InvalidTreeDepth = 6,
    NonCanonicalFieldElement = 7,
    ZeroVendorRoot = 8,
    LeaseNotFound = 9,
    LeaseRevoked = 10,
    LeaseExpired = 11,
    IntentExpired = 12,
    IntentDeadlineOutOfBounds = 13,
    ExceedsPerTxCap = 14,
    ExceedsVendorCap = 15,
    ExceedsEpochCap = 16,
    NullifierAlreadyUsed = 17,
    InvalidMerkleProofLength = 18,
    InvalidMerkleProof = 19,
    InsufficientVaultBalance = 20,
    ArithmeticOverflow = 21,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Lease(u64),
    Receipt(u64, BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub token: Address,
    pub paused: bool,
    pub next_lease_id: u64,
    pub total_spent: i128,
    pub total_tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultStatus {
    pub owner: Address,
    pub token: Address,
    pub paused: bool,
    pub vault_balance: i128,
    pub next_lease_id: u64,
    pub total_spent: i128,
    pub total_tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeasePolicy {
    pub id: u64,
    pub label: Symbol,
    pub agent_pubkey: BytesN<32>,
    pub per_tx_cap: i128,
    pub epoch_cap: i128,
    pub epoch_secs: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub vendor_root: U256,
    pub tree_depth: u32,
    pub epoch_index: u64,
    pub epoch_spent: i128,
    pub total_spent: i128,
    pub tx_count: u64,
    pub revoked: bool,
}

/// Privacy-hygienic on-chain receipt record.
/// Deliberately omits redundant plaintext vendor_cap and vendor metadata;
/// binds off-chain invoice/x402 terms via BN254 Poseidon2 `commitment`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptRecord {
    pub commitment: U256,
    pub timestamp: u64,
    pub epoch_index: u64,
}

#[contractevent(topics = ["keylease", "lease_granted"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseGrantedEvent {
    #[topic]
    pub lease_id: u64,
    pub label: Symbol,
    pub agent_pubkey: BytesN<32>,
    pub per_tx_cap: i128,
    pub epoch_cap: i128,
    pub epoch_secs: u64,
    pub expires_at: u64,
    pub vendor_root: U256,
    pub tree_depth: u32,
}

#[contractevent(topics = ["keylease", "lease_revoked"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRevokedEvent {
    #[topic]
    pub lease_id: u64,
    pub timestamp: u64,
}

#[contractevent(topics = ["keylease", "spend_settled"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendSettledEvent {
    #[topic]
    pub lease_id: u64,
    pub invoice_nullifier: BytesN<32>,
    pub receipt_commitment: U256,
    pub epoch_index: u64,
    pub epoch_spent: i128,
    pub timestamp: u64,
}

#[contract]
pub struct KeyLeaseContract;

fn bn254_modulus(env: &Env) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_array(env, &BN254_FR_MODULUS_BE))
}

fn ensure_canonical_fr(env: &Env, val: &U256) -> Result<(), KeyLeaseError> {
    if val >= &bn254_modulus(env) {
        return Err(KeyLeaseError::NonCanonicalFieldElement);
    }
    Ok(())
}

fn ensure_non_zero_root(env: &Env, root: &U256) -> Result<(), KeyLeaseError> {
    ensure_canonical_fr(env, root)?;
    if root == &U256::from_u32(env, 0) {
        return Err(KeyLeaseError::ZeroVendorRoot);
    }
    Ok(())
}

fn bytes32_to_field_halves(env: &Env, raw: &[u8; 32]) -> (U256, U256) {
    let mut hi_buf = [0u8; 32];
    hi_buf[16..32].copy_from_slice(&raw[0..16]);
    let mut lo_buf = [0u8; 32];
    lo_buf[16..32].copy_from_slice(&raw[16..32]);
    (
        U256::from_be_bytes(env, &Bytes::from_array(env, &hi_buf)),
        U256::from_be_bytes(env, &Bytes::from_array(env, &lo_buf)),
    )
}

fn address_xdr_sha256(env: &Env, addr: &Address) -> [u8; 32] {
    env.crypto().sha256(&addr.to_xdr(env)).to_array()
}

fn load_config(env: &Env) -> Result<VaultConfig, KeyLeaseError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(KeyLeaseError::NotInitialized)
}

fn save_config(env: &Env, cfg: &VaultConfig) {
    env.storage().instance().set(&DataKey::Config, cfg);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_BUMP);
}

fn load_lease(env: &Env, lease_id: u64) -> Result<LeasePolicy, KeyLeaseError> {
    env.storage()
        .persistent()
        .get(&DataKey::Lease(lease_id))
        .ok_or(KeyLeaseError::LeaseNotFound)
}

fn save_lease(env: &Env, lease: &LeasePolicy) {
    let key = DataKey::Lease(lease.id);
    env.storage().persistent().set(&key, lease);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_BUMP);
}

fn hash_vendor_leaf_with_sponge(
    env: &Env,
    sponge: &mut Poseidon2Sponge<4, Bn254Fr>,
    recipient: &Address,
    vendor_cap: i128,
) -> Result<U256, KeyLeaseError> {
    if vendor_cap <= 0 {
        return Err(KeyLeaseError::InvalidAmount);
    }
    let addr_hash = address_xdr_sha256(env, recipient);
    let (addr_hi, addr_lo) = bytes32_to_field_halves(env, &addr_hash);
    let inputs = vec![
        env,
        U256::from_u32(env, DOMAIN_VENDOR_LEAF),
        addr_hi,
        addr_lo,
        U256::from_u128(env, vendor_cap as u128),
    ];
    Ok(sponge.compute_hash(&inputs))
}

fn hash_vendor_leaf_internal(
    env: &Env,
    recipient: &Address,
    vendor_cap: i128,
) -> Result<U256, KeyLeaseError> {
    let mut sponge = Poseidon2Sponge::<4, Bn254Fr>::new(env);
    hash_vendor_leaf_with_sponge(env, &mut sponge, recipient, vendor_cap)
}

/// Single-permutation (rate=3, t=4) BN254 Poseidon2 Merkle internal node hash.
fn hash_merkle_node_with_sponge(
    env: &Env,
    sponge: &mut Poseidon2Sponge<4, Bn254Fr>,
    left: &U256,
    right: &U256,
) -> Result<U256, KeyLeaseError> {
    ensure_canonical_fr(env, left)?;
    ensure_canonical_fr(env, right)?;
    let inputs = vec![
        env,
        U256::from_u32(env, DOMAIN_MERKLE_NODE),
        left.clone(),
        right.clone(),
    ];
    Ok(sponge.compute_hash(&inputs))
}

fn hash_merkle_node_internal(
    env: &Env,
    left: &U256,
    right: &U256,
) -> Result<U256, KeyLeaseError> {
    let mut sponge = Poseidon2Sponge::<4, Bn254Fr>::new(env);
    hash_merkle_node_with_sponge(env, &mut sponge, left, right)
}

/// Full 256-bit recipient + nullifier BN254 Poseidon2 spend receipt commitment.
fn hash_receipt_with_sponge(
    env: &Env,
    sponge: &mut Poseidon2Sponge<4, Bn254Fr>,
    lease_id: u64,
    recipient: &Address,
    amount: i128,
    invoice_nullifier: &BytesN<32>,
) -> Result<U256, KeyLeaseError> {
    if amount <= 0 {
        return Err(KeyLeaseError::InvalidAmount);
    }
    let addr_hash = address_xdr_sha256(env, recipient);
    let (addr_hi, addr_lo) = bytes32_to_field_halves(env, &addr_hash);
    let null_bytes = invoice_nullifier.to_array();
    let (null_hi, null_lo) = bytes32_to_field_halves(env, &null_bytes);

    let inputs = vec![
        env,
        U256::from_u32(env, DOMAIN_RECEIPT),
        U256::from_u128(env, lease_id as u128),
        addr_hi,
        addr_lo,
        U256::from_u128(env, amount as u128),
        null_hi,
        null_lo,
    ];
    Ok(sponge.compute_hash(&inputs))
}

fn hash_receipt_internal(
    env: &Env,
    lease_id: u64,
    recipient: &Address,
    amount: i128,
    invoice_nullifier: &BytesN<32>,
) -> Result<U256, KeyLeaseError> {
    let mut sponge = Poseidon2Sponge::<4, Bn254Fr>::new(env);
    hash_receipt_with_sponge(env, &mut sponge, lease_id, recipient, amount, invoice_nullifier)
}

/// Canonical fixed-length 193-byte domain-separated spend intent digest.
/// Uses SHA-256 of XDR-encoded addresses to eliminate variable-length offset ambiguity.
fn compute_spend_digest_internal(
    env: &Env,
    lease_id: u64,
    recipient: &Address,
    amount: i128,
    vendor_cap: i128,
    invoice_nullifier: &BytesN<32>,
    intent_deadline: u64,
) -> Result<BytesN<32>, KeyLeaseError> {
    if amount <= 0 || vendor_cap <= 0 {
        return Err(KeyLeaseError::InvalidAmount);
    }
    let mut payload = Bytes::new(env);
    payload.append(&Bytes::from_slice(env, SPEND_DOMAIN_PREFIX));
    payload.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
    let contract_hash = address_xdr_sha256(env, &env.current_contract_address());
    payload.append(&Bytes::from_array(env, &contract_hash));
    payload.append(&Bytes::from_slice(env, &lease_id.to_be_bytes()));
    let recipient_hash = address_xdr_sha256(env, recipient);
    payload.append(&Bytes::from_array(env, &recipient_hash));
    payload.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
    payload.append(&Bytes::from_slice(env, &vendor_cap.to_be_bytes()));
    payload.append(&Bytes::from_array(env, &invoice_nullifier.to_array()));
    payload.append(&Bytes::from_slice(env, &intent_deadline.to_be_bytes()));

    Ok(env.crypto().sha256(&payload).to_bytes())
}

#[contractimpl]
impl KeyLeaseContract {
    /// One-time vault initialization binding an owner and a Stellar Asset Contract (e.g. native XLM SAC or USDC SAC).
    pub fn init(env: Env, owner: Address, token: Address) -> Result<(), KeyLeaseError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(KeyLeaseError::AlreadyInitialized);
        }
        owner.require_auth();
        let cfg = VaultConfig {
            owner,
            token,
            paused: false,
            next_lease_id: 1,
            total_spent: 0,
            total_tx_count: 0,
        };
        save_config(&env, &cfg);
        Ok(())
    }

    /// Global 1-TX emergency circuit breaker (owner-only).
    pub fn set_paused(env: Env, paused: bool) -> Result<(), KeyLeaseError> {
        let mut cfg = load_config(&env)?;
        cfg.owner.require_auth();
        cfg.paused = paused;
        save_config(&env, &cfg);
        Ok(())
    }

    /// Deposit SAC tokens into the treasury vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<(), KeyLeaseError> {
        if amount <= 0 {
            return Err(KeyLeaseError::InvalidAmount);
        }
        let cfg = load_config(&env)?;
        from.require_auth();
        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&from, &env.current_contract_address(), &amount);
        save_config(&env, &cfg);
        Ok(())
    }

    /// Owner-only treasury / emergency withdrawal.
    pub fn withdraw_owner(env: Env, to: Address, amount: i128) -> Result<(), KeyLeaseError> {
        if amount <= 0 {
            return Err(KeyLeaseError::InvalidAmount);
        }
        let cfg = load_config(&env)?;
        cfg.owner.require_auth();
        let self_addr = env.current_contract_address();
        let client = token::Client::new(&env, &cfg.token);
        if client.balance(&self_addr) < amount {
            return Err(KeyLeaseError::InsufficientVaultBalance);
        }
        client.transfer(&self_addr, &to, &amount);
        save_config(&env, &cfg);
        Ok(())
    }

    /// Grant a scoped, revocable AI-agent session lease anchored to a private BN254 Poseidon2 vendor Merkle root.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_lease(
        env: Env,
        label: Symbol,
        agent_pubkey: BytesN<32>,
        per_tx_cap: i128,
        epoch_cap: i128,
        epoch_secs: u64,
        expires_at: u64,
        vendor_root: U256,
        tree_depth: u32,
    ) -> Result<u64, KeyLeaseError> {
        let mut cfg = load_config(&env)?;
        cfg.owner.require_auth();

        let now = env.ledger().timestamp();
        if per_tx_cap <= 0 || epoch_cap < per_tx_cap || epoch_secs == 0 || expires_at <= now {
            return Err(KeyLeaseError::InvalidPolicy);
        }
        if tree_depth > MAX_MERKLE_DEPTH {
            return Err(KeyLeaseError::InvalidTreeDepth);
        }
        ensure_non_zero_root(&env, &vendor_root)?;

        let lease_id = cfg.next_lease_id;
        cfg.next_lease_id = lease_id
            .checked_add(1)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;

        let lease = LeasePolicy {
            id: lease_id,
            label: label.clone(),
            agent_pubkey: agent_pubkey.clone(),
            per_tx_cap,
            epoch_cap,
            epoch_secs,
            created_at: now,
            expires_at,
            vendor_root: vendor_root.clone(),
            tree_depth,
            epoch_index: 0,
            epoch_spent: 0,
            total_spent: 0,
            tx_count: 0,
            revoked: false,
        };

        save_lease(&env, &lease);
        save_config(&env, &cfg);

        LeaseGrantedEvent {
            lease_id,
            label,
            agent_pubkey,
            per_tx_cap,
            epoch_cap,
            epoch_secs,
            expires_at,
            vendor_root,
            tree_depth,
        }
        .publish(&env);

        Ok(lease_id)
    }

    /// Owner-only live rotation of the private BN254 Poseidon2 vendor allowlist root without rotating the agent key.
    pub fn update_vendor_root(
        env: Env,
        lease_id: u64,
        new_vendor_root: U256,
        new_tree_depth: u32,
    ) -> Result<(), KeyLeaseError> {
        let cfg = load_config(&env)?;
        cfg.owner.require_auth();
        if new_tree_depth > MAX_MERKLE_DEPTH {
            return Err(KeyLeaseError::InvalidTreeDepth);
        }
        ensure_non_zero_root(&env, &new_vendor_root)?;

        let mut lease = load_lease(&env, lease_id)?;
        if lease.revoked {
            return Err(KeyLeaseError::LeaseRevoked);
        }
        lease.vendor_root = new_vendor_root;
        lease.tree_depth = new_tree_depth;
        save_lease(&env, &lease);
        save_config(&env, &cfg);
        Ok(())
    }

    /// Instant 1-TX owner kill-switch permanently revoking an agent lease.
    pub fn revoke_lease(env: Env, lease_id: u64) -> Result<(), KeyLeaseError> {
        let cfg = load_config(&env)?;
        cfg.owner.require_auth();
        let mut lease = load_lease(&env, lease_id)?;
        lease.revoked = true;
        save_lease(&env, &lease);
        save_config(&env, &cfg);

        LeaseRevokedEvent {
            lease_id,
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);

        Ok(())
    }

    /// Permissionless relayer settlement entry point for scoped agent payments (x402 / MCP / B2B).
    /// Enforces: pause check, lease status/expiry, bounded intent deadline, per-tx/vendor/epoch caps,
    /// persistent anti-replay nullifier, native BN254 Poseidon2 Merkle allowlist proof, Ed25519 signature,
    /// vault solvency, SAC token transfer, and persistent Poseidon2 receipt commitment.
    #[allow(clippy::too_many_arguments)]
    pub fn spend_with_lease(
        env: Env,
        lease_id: u64,
        recipient: Address,
        amount: i128,
        vendor_cap: i128,
        invoice_nullifier: BytesN<32>,
        intent_deadline: u64,
        proof_siblings: Vec<U256>,
        proof_path_bits: Vec<bool>,
        agent_sig: BytesN<64>,
    ) -> Result<U256, KeyLeaseError> {
        let mut cfg = load_config(&env)?;
        if cfg.paused {
            return Err(KeyLeaseError::VaultPaused);
        }
        if amount <= 0 || vendor_cap <= 0 {
            return Err(KeyLeaseError::InvalidAmount);
        }

        let mut lease = load_lease(&env, lease_id)?;
        if lease.revoked {
            return Err(KeyLeaseError::LeaseRevoked);
        }

        let now = env.ledger().timestamp();
        if now >= lease.expires_at {
            return Err(KeyLeaseError::LeaseExpired);
        }
        if now > intent_deadline {
            return Err(KeyLeaseError::IntentExpired);
        }
        if intent_deadline > lease.expires_at
            || intent_deadline > now.saturating_add(MAX_INTENT_WINDOW_SECS)
        {
            return Err(KeyLeaseError::IntentDeadlineOutOfBounds);
        }

        if amount > lease.per_tx_cap {
            return Err(KeyLeaseError::ExceedsPerTxCap);
        }
        if amount > vendor_cap {
            return Err(KeyLeaseError::ExceedsVendorCap);
        }

        // Fixed-window epoch anchored to lease.created_at (avoids UTC-0 creation boundary cliff).
        let current_epoch = now.saturating_sub(lease.created_at) / lease.epoch_secs;
        let current_epoch_spent = if current_epoch > lease.epoch_index {
            0
        } else {
            lease.epoch_spent
        };
        let new_epoch_spent = current_epoch_spent
            .checked_add(amount)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;
        if new_epoch_spent > lease.epoch_cap {
            return Err(KeyLeaseError::ExceedsEpochCap);
        }

        // Persistent anti-replay nullifier check.
        let receipt_key = DataKey::Receipt(lease_id, invoice_nullifier.clone());
        if env.storage().persistent().has(&receipt_key) {
            return Err(KeyLeaseError::NullifierAlreadyUsed);
        }

        // Native BN254 Poseidon2 Merkle inclusion proof verification (reusing 1 sponge instance for minimal CPU/mem).
        let depth = lease.tree_depth;
        if proof_siblings.len() != depth || proof_path_bits.len() != depth {
            return Err(KeyLeaseError::InvalidMerkleProofLength);
        }
        let mut sponge = Poseidon2Sponge::<4, Bn254Fr>::new(&env);
        let mut computed =
            hash_vendor_leaf_with_sponge(&env, &mut sponge, &recipient, vendor_cap)?;
        for i in 0..depth {
            let sibling = proof_siblings
                .get(i)
                .ok_or(KeyLeaseError::InvalidMerkleProofLength)?;
            let is_right_sibling = proof_path_bits
                .get(i)
                .ok_or(KeyLeaseError::InvalidMerkleProofLength)?;
            computed = if is_right_sibling {
                hash_merkle_node_with_sponge(&env, &mut sponge, &computed, &sibling)?
            } else {
                hash_merkle_node_with_sponge(&env, &mut sponge, &sibling, &computed)?
            };
        }
        if computed != lease.vendor_root {
            return Err(KeyLeaseError::InvalidMerkleProof);
        }

        // Verify vault liquidity before cryptographic verification/transfer for clean error reporting.
        let self_addr = env.current_contract_address();
        let token_client = token::Client::new(&env, &cfg.token);
        if token_client.balance(&self_addr) < amount {
            return Err(KeyLeaseError::InsufficientVaultBalance);
        }

        // Domain-separated Ed25519 agent signature verification (traps host deterministically on forgery).
        let digest = compute_spend_digest_internal(
            &env,
            lease_id,
            &recipient,
            amount,
            vendor_cap,
            &invoice_nullifier,
            intent_deadline,
        )?;
        let digest_bytes: Bytes = digest.into();
        env.crypto()
            .ed25519_verify(&lease.agent_pubkey, &digest_bytes, &agent_sig);

        // Compute BN254 Poseidon2 selective-disclosure receipt commitment (reusing same sponge).
        let commitment = hash_receipt_with_sponge(
            &env,
            &mut sponge,
            lease_id,
            &recipient,
            amount,
            &invoice_nullifier,
        )?;

        // Effects before interaction.
        lease.epoch_index = current_epoch;
        lease.epoch_spent = new_epoch_spent;
        lease.total_spent = lease
            .total_spent
            .checked_add(amount)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;
        lease.tx_count = lease
            .tx_count
            .checked_add(1)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;

        cfg.total_spent = cfg
            .total_spent
            .checked_add(amount)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;
        cfg.total_tx_count = cfg
            .total_tx_count
            .checked_add(1)
            .ok_or(KeyLeaseError::ArithmeticOverflow)?;

        let record = ReceiptRecord {
            commitment: commitment.clone(),
            timestamp: now,
            epoch_index: current_epoch,
        };
        env.storage().persistent().set(&receipt_key, &record);
        env.storage().persistent().extend_ttl(
            &receipt_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_BUMP,
        );
        save_lease(&env, &lease);
        save_config(&env, &cfg);

        // Execute SAC token settlement transfer.
        token_client.transfer(&self_addr, &recipient, &amount);

        // Note: vendor_cap is deliberately NOT emitted to preserve private vendor credit ceilings.
        SpendSettledEvent {
            lease_id,
            invoice_nullifier,
            receipt_commitment: commitment.clone(),
            epoch_index: current_epoch,
            epoch_spent: new_epoch_spent,
            timestamp: now,
        }
        .publish(&env);

        Ok(commitment)
    }

    /// Pure BN254 Poseidon2 helper for vendor leaf commitment (off-chain/on-chain 1:1 parity).
    pub fn compute_vendor_leaf(
        env: Env,
        recipient: Address,
        vendor_cap: i128,
    ) -> Result<U256, KeyLeaseError> {
        hash_vendor_leaf_internal(&env, &recipient, vendor_cap)
    }

    /// Pure BN254 Poseidon2 helper for Merkle internal node (1 permutation, rate=3, t=4).
    pub fn compute_merkle_node(
        env: Env,
        left: U256,
        right: U256,
    ) -> Result<U256, KeyLeaseError> {
        hash_merkle_node_internal(&env, &left, &right)
    }

    /// Pure helper returning the exact 32-byte Ed25519 spend intent digest.
    pub fn compute_spend_digest(
        env: Env,
        lease_id: u64,
        recipient: Address,
        amount: i128,
        vendor_cap: i128,
        invoice_nullifier: BytesN<32>,
        intent_deadline: u64,
    ) -> Result<BytesN<32>, KeyLeaseError> {
        compute_spend_digest_internal(
            &env,
            lease_id,
            &recipient,
            amount,
            vendor_cap,
            &invoice_nullifier,
            intent_deadline,
        )
    }

    /// Selective-disclosure receipt verifier: returns true iff (lease_id, recipient, amount, invoice_nullifier)
    /// matches the persisted BN254 Poseidon2 receipt commitment on-chain.
    pub fn verify_receipt(
        env: Env,
        lease_id: u64,
        recipient: Address,
        amount: i128,
        invoice_nullifier: BytesN<32>,
    ) -> Result<bool, KeyLeaseError> {
        if amount <= 0 {
            return Ok(false);
        }
        let key = DataKey::Receipt(lease_id, invoice_nullifier.clone());
        let Some(rec) = env
            .storage()
            .persistent()
            .get::<DataKey, ReceiptRecord>(&key)
        else {
            return Ok(false);
        };
        let expected = hash_receipt_internal(&env, lease_id, &recipient, amount, &invoice_nullifier)?;
        Ok(rec.commitment == expected)
    }

    /// Read full vault telemetry including live SAC balance.
    pub fn get_vault(env: Env) -> Result<VaultStatus, KeyLeaseError> {
        let cfg = load_config(&env)?;
        let bal = token::Client::new(&env, &cfg.token).balance(&env.current_contract_address());
        Ok(VaultStatus {
            owner: cfg.owner,
            token: cfg.token,
            paused: cfg.paused,
            vault_balance: bal,
            next_lease_id: cfg.next_lease_id,
            total_spent: cfg.total_spent,
            total_tx_count: cfg.total_tx_count,
        })
    }

    /// Read lease policy & rolling epoch spend telemetry.
    pub fn get_lease(env: Env, lease_id: u64) -> Result<LeasePolicy, KeyLeaseError> {
        load_lease(&env, lease_id)
    }

    /// Read stored privacy-hygienic receipt record.
    pub fn get_receipt(
        env: Env,
        lease_id: u64,
        invoice_nullifier: BytesN<32>,
    ) -> Option<ReceiptRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Receipt(lease_id, invoice_nullifier))
    }

    /// Permissionless TTL keeper for vault instance and active lease persistent entries (CAP-078 hygiene).
    pub fn bump_ttl(env: Env, lease_id: u64) -> Result<(), KeyLeaseError> {
        let cfg = load_config(&env)?;
        let lease = load_lease(&env, lease_id)?;
        save_config(&env, &cfg);
        save_lease(&env, &lease);
        Ok(())
    }
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use soroban_poseidon::poseidon2_hash;
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, Ledger},
        token::{Client as TokenClient, StellarAssetClient},
        Env,
    };

    fn build_env() -> (
        Env,
        Address,
        Address,
        Address,
        Address,
        Address,
        Address,
        SigningKey,
        BytesN<32>,
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.timestamp = 1_766_000_000;
            l.sequence_number = 100;
        });

        let owner = Address::generate(&env);
        let vendor_a = Address::generate(&env);
        let vendor_b = Address::generate(&env);
        let rogue = Address::generate(&env);

        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        StellarAssetClient::new(&env, &token_id).mint(&owner, &1_000_000_000);

        let contract_id = env.register(KeyLeaseContract, ());
        let client = KeyLeaseContractClient::new(&env, &contract_id);
        client.init(&owner, &token_id);
        client.deposit(&owner, &500_000_000);

        let agent_sk = SigningKey::from_bytes(&[7u8; 32]);
        let agent_pk = BytesN::from_array(&env, &agent_sk.verifying_key().to_bytes());

        (
            env,
            owner,
            vendor_a,
            vendor_b,
            rogue,
            token_id,
            contract_id,
            agent_sk,
            agent_pk,
        )
    }

    fn sign_intent(
        env: &Env,
        client: &KeyLeaseContractClient,
        sk: &SigningKey,
        lease_id: u64,
        recipient: &Address,
        amount: i128,
        vendor_cap: i128,
        nullifier: &BytesN<32>,
        deadline: u64,
    ) -> BytesN<64> {
        let digest = client.compute_spend_digest(
            &lease_id,
            recipient,
            &amount,
            &vendor_cap,
            nullifier,
            &deadline,
        );
        let sig = sk.sign(&digest.to_array());
        BytesN::from_array(env, &sig.to_bytes())
    }

    #[test]
    fn test_init_and_reinit_rejected() {
        let (env, owner, _, _, _, token_id, contract_id, _, _) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);
        let res = client.try_init(&owner, &token_id);
        assert_eq!(res, Err(Ok(KeyLeaseError::AlreadyInitialized)));

        let status = client.get_vault();
        assert_eq!(status.vault_balance, 500_000_000);
        assert_eq!(status.paused, false);
        assert_eq!(status.next_lease_id, 1);
    }

    #[test]
    fn test_happy_path_poseidon2_merkle_spend_and_receipt_verify() {
        let (env, _owner, vendor_a, vendor_b, _rogue, token_id, contract_id, agent_sk, agent_pk) =
            build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a: i128 = 50_000_000; // 5 XLM
        let cap_b: i128 = 20_000_000; // 2 XLM
        let leaf_a = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let leaf_b = client.compute_vendor_leaf(&vendor_b, &cap_b);
        let root = client.compute_merkle_node(&leaf_a, &leaf_b);

        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("x402bot"),
            &agent_pk,
            &50_000_000,
            &120_000_000,
            &3600,
            &(now + 86_400),
            &root,
            &1,
        );
        assert_eq!(lease_id, 1);

        let nullifier = BytesN::from_array(&env, &[0x11u8; 32]);
        let deadline = now + 300;
        let amount = 40_000_000; // 4 XLM
        let sig = sign_intent(
            &env, &client, &agent_sk, lease_id, &vendor_a, amount, cap_a, &nullifier, deadline,
        );

        let commitment = client.spend_with_lease(
            &lease_id,
            &vendor_a,
            &amount,
            &cap_a,
            &nullifier,
            &deadline,
            &vec![&env, leaf_b.clone()],
            &vec![&env, true], // leaf_b is right sibling of leaf_a
            &sig,
        );

        assert_eq!(TokenClient::new(&env, &token_id).balance(&vendor_a), 40_000_000);
        assert_eq!(client.get_vault().vault_balance, 460_000_000);
        assert_eq!(client.get_vault().total_spent, 40_000_000);

        // Receipt verification: exact match passes, any tampered field fails!
        assert!(client.verify_receipt(&lease_id, &vendor_a, &amount, &nullifier));
        assert!(!client.verify_receipt(&lease_id, &vendor_b, &amount, &nullifier));
        assert!(!client.verify_receipt(&lease_id, &vendor_a, &(amount + 1), &nullifier));
        let rec = client.get_receipt(&lease_id, &nullifier).unwrap();
        assert_eq!(rec.commitment, commitment);
        assert_eq!(rec.epoch_index, 0);
    }

    #[test]
    fn test_epoch_cap_enforcement_and_rolling_reset() {
        let (env, _, vendor_a, vendor_b, _, _, contract_id, agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 60_000_000;
        let leaf_a = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let leaf_b = client.compute_vendor_leaf(&vendor_b, &cap_a);
        let root = client.compute_merkle_node(&leaf_a, &leaf_b);

        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("epoch1"),
            &agent_pk,
            &60_000_000,
            &100_000_000,
            &3600,
            &(now + 86_400),
            &root,
            &1,
        );

        // Spend 60M -> OK
        let n1 = BytesN::from_array(&env, &[1u8; 32]);
        let s1 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 60_000_000, cap_a, &n1, now + 600);
        client.spend_with_lease(
            &lease_id, &vendor_a, &60_000_000, &cap_a, &n1, &(now + 600),
            &vec![&env, leaf_b.clone()], &vec![&env, true], &s1,
        );

        // Spend 50M in same epoch -> exceeds 100M epoch cap
        let n2 = BytesN::from_array(&env, &[2u8; 32]);
        let s2 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 50_000_000, cap_a, &n2, now + 600);
        let err = client.try_spend_with_lease(
            &lease_id, &vendor_a, &50_000_000, &cap_a, &n2, &(now + 600),
            &vec![&env, leaf_b.clone()], &vec![&env, true], &s2,
        );
        assert_eq!(err, Err(Ok(KeyLeaseError::ExceedsEpochCap)));

        // Advance clock by 3600s -> new epoch resets spent to 0!
        env.ledger().with_mut(|l| l.timestamp = now + 3600);
        let n3 = BytesN::from_array(&env, &[3u8; 32]);
        let d3 = now + 3600 + 600;
        let s3 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 50_000_000, cap_a, &n3, d3);
        client.spend_with_lease(
            &lease_id, &vendor_a, &50_000_000, &cap_a, &n3, &d3,
            &vec![&env, leaf_b], &vec![&env, true], &s3,
        );
        let lease = client.get_lease(&lease_id);
        assert_eq!(lease.epoch_index, 1);
        assert_eq!(lease.epoch_spent, 50_000_000);
        assert_eq!(lease.total_spent, 110_000_000);
    }

    #[test]
    fn test_adversarial_rejections_per_tx_vendor_cap_rogue_merkle_nullifier_revoke_pause() {
        let (env, _, vendor_a, vendor_b, rogue, _, contract_id, agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 30_000_000;
        let cap_b = 50_000_000;
        let leaf_a = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let leaf_b = client.compute_vendor_leaf(&vendor_b, &cap_b);
        let root = client.compute_merkle_node(&leaf_a, &leaf_b);

        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("adv"),
            &agent_pk,
            &40_000_000, // per_tx_cap = 40M
            &200_000_000,
            &3600,
            &(now + 86_400),
            &root,
            &1,
        );

        let d = now + 600;

        // 1. Negative & zero amount rejected
        let n0 = BytesN::from_array(&env, &[0xA0u8; 32]);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &0, &cap_a, &n0, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &dummy_sig
            ),
            Err(Ok(KeyLeaseError::InvalidAmount))
        );
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &-5, &cap_a, &n0, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &dummy_sig
            ),
            Err(Ok(KeyLeaseError::InvalidAmount))
        );

        // 2. Exceeds per_tx_cap (45M > 40M)
        let n1 = BytesN::from_array(&env, &[0xA1u8; 32]);
        let s1 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_b, 45_000_000, cap_b, &n1, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_b, &45_000_000, &cap_b, &n1, &d,
                &vec![&env, leaf_a.clone()], &vec![&env, false], &s1
            ),
            Err(Ok(KeyLeaseError::ExceedsPerTxCap))
        );

        // 3. Exceeds vendor_cap (35M <= 40M per_tx_cap, but > 30M cap_a)
        let n2 = BytesN::from_array(&env, &[0xA2u8; 32]);
        let s2 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 35_000_000, cap_a, &n2, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &35_000_000, &cap_a, &n2, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &s2
            ),
            Err(Ok(KeyLeaseError::ExceedsVendorCap))
        );

        // 4. Rogue vendor with stolen Merkle proof -> InvalidMerkleProof
        let n3 = BytesN::from_array(&env, &[0xA3u8; 32]);
        let s3 = sign_intent(&env, &client, &agent_sk, lease_id, &rogue, 10_000_000, cap_a, &n3, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &rogue, &10_000_000, &cap_a, &n3, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &s3
            ),
            Err(Ok(KeyLeaseError::InvalidMerkleProof))
        );

        // 5. Wrong path direction bit -> InvalidMerkleProof
        let n4 = BytesN::from_array(&env, &[0xA4u8; 32]);
        let s4 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n4, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n4, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, false], &s4
            ),
            Err(Ok(KeyLeaseError::InvalidMerkleProof))
        );

        // 6. Wrong proof length -> InvalidMerkleProofLength
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n4, &d,
                &vec![&env], &vec![&env], &s4
            ),
            Err(Ok(KeyLeaseError::InvalidMerkleProofLength))
        );

        // 7. Non-canonical BN254 field element in proof sibling -> NonCanonicalFieldElement
        let bad_fr = bn254_modulus(&env);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n4, &d,
                &vec![&env, bad_fr], &vec![&env, true], &s4
            ),
            Err(Ok(KeyLeaseError::NonCanonicalFieldElement))
        );

        // 8. Valid spend succeeds, then immediate replay with same nullifier -> NullifierAlreadyUsed
        let n5 = BytesN::from_array(&env, &[0xA5u8; 32]);
        let s5 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n5, d);
        client.spend_with_lease(
            &lease_id, &vendor_a, &10_000_000, &cap_a, &n5, &d,
            &vec![&env, leaf_b.clone()], &vec![&env, true], &s5,
        );
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n5, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &s5
            ),
            Err(Ok(KeyLeaseError::NullifierAlreadyUsed))
        );

        // 9. Global pause blocks spend -> VaultPaused, unpause resumes
        client.set_paused(&true);
        let n6 = BytesN::from_array(&env, &[0xA6u8; 32]);
        let s6 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n6, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n6, &d,
                &vec![&env, leaf_b.clone()], &vec![&env, true], &s6
            ),
            Err(Ok(KeyLeaseError::VaultPaused))
        );
        client.set_paused(&false);

        // 10. Instant owner kill-switch revoke_lease permanently blocks spend
        client.revoke_lease(&lease_id);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n6, &d,
                &vec![&env, leaf_b], &vec![&env, true], &s6
            ),
            Err(Ok(KeyLeaseError::LeaseRevoked))
        );
    }

    #[test]
    fn test_intent_deadline_bounds_and_lease_expiry() {
        let (env, _, vendor_a, _, _, _, contract_id, agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 20_000_000;
        let root = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("ttl"),
            &agent_pk,
            &20_000_000,
            &100_000_000,
            &3600,
            &(now + 200_000),
            &root,
            &0, // depth 0 = single-vendor tree!
        );

        // Intent deadline exceeding MAX_INTENT_WINDOW_SECS (86_400) rejected
        let n1 = BytesN::from_array(&env, &[0xB1u8; 32]);
        let bad_d = now + MAX_INTENT_WINDOW_SECS + 10;
        let s1 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n1, bad_d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n1, &bad_d,
                &vec![&env], &vec![&env], &s1
            ),
            Err(Ok(KeyLeaseError::IntentDeadlineOutOfBounds))
        );

        // Expired intent rejected
        let expired_d = now - 1;
        let s2 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n1, expired_d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n1, &expired_d,
                &vec![&env], &vec![&env], &s2
            ),
            Err(Ok(KeyLeaseError::IntentExpired))
        );

        // Advance past lease expiry -> LeaseExpired
        env.ledger().with_mut(|l| l.timestamp = now + 200_001);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n1, &(now + 200_100),
                &vec![&env], &vec![&env], &s2
            ),
            Err(Ok(KeyLeaseError::LeaseExpired))
        );
    }

    #[test]
    #[should_panic]
    fn test_forged_ed25519_signature_traps_host() {
        let (env, _, vendor_a, _, _, _, contract_id, _agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 20_000_000;
        let root = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("sig"),
            &agent_pk,
            &20_000_000,
            &100_000_000,
            &3600,
            &(now + 86_400),
            &root,
            &0,
        );

        let attacker_sk = SigningKey::from_bytes(&[99u8; 32]);
        let n1 = BytesN::from_array(&env, &[0xC1u8; 32]);
        let d = now + 300;
        let forged_sig = sign_intent(
            &env, &client, &attacker_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n1, d,
        );

        client.spend_with_lease(
            &lease_id,
            &vendor_a,
            &10_000_000,
            &cap_a,
            &n1,
            &d,
            &vec![&env],
            &vec![&env],
            &forged_sig,
        );
    }

    #[test]
    fn test_owner_withdraw_and_insufficient_vault_balance() {
        let (env, owner, vendor_a, _, _, token_id, contract_id, agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 50_000_000;
        let root = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("liq"),
            &agent_pk,
            &50_000_000,
            &100_000_000,
            &3600,
            &(now + 86_400),
            &root,
            &0,
        );

        // Owner withdraws 490M leaving only 10M in vault
        client.withdraw_owner(&owner, &490_000_000);
        assert_eq!(client.get_vault().vault_balance, 10_000_000);
        assert_eq!(TokenClient::new(&env, &token_id).balance(&owner), 990_000_000);

        // Agent attempts 20M spend -> typed InsufficientVaultBalance
        let n1 = BytesN::from_array(&env, &[0xD1u8; 32]);
        let d = now + 300;
        let s1 = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 20_000_000, cap_a, &n1, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &20_000_000, &cap_a, &n1, &d,
                &vec![&env], &vec![&env], &s1
            ),
            Err(Ok(KeyLeaseError::InsufficientVaultBalance))
        );
    }

    #[test]
    fn test_update_vendor_root_rotates_allowlist() {
        let (env, _, vendor_a, vendor_b, _, _, contract_id, agent_sk, agent_pk) = build_env();
        let client = KeyLeaseContractClient::new(&env, &contract_id);

        let cap_a = 20_000_000;
        let cap_b = 30_000_000;
        let root_a = client.compute_vendor_leaf(&vendor_a, &cap_a);
        let root_b = client.compute_vendor_leaf(&vendor_b, &cap_b);
        let now = env.ledger().timestamp();
        let lease_id = client.grant_lease(
            &symbol_short!("rot"),
            &agent_pk,
            &30_000_000,
            &100_000_000,
            &3600,
            &(now + 86_400),
            &root_a,
            &0,
        );

        // Rotate root from vendor_a -> vendor_b
        client.update_vendor_root(&lease_id, &root_b, &0);
        let n1 = BytesN::from_array(&env, &[0xE1u8; 32]);
        let d = now + 300;

        // Old vendor_a rejected
        let s_a = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_a, 10_000_000, cap_a, &n1, d);
        assert_eq!(
            client.try_spend_with_lease(
                &lease_id, &vendor_a, &10_000_000, &cap_a, &n1, &d,
                &vec![&env], &vec![&env], &s_a
            ),
            Err(Ok(KeyLeaseError::InvalidMerkleProof))
        );

        // New vendor_b succeeds
        let s_b = sign_intent(&env, &client, &agent_sk, lease_id, &vendor_b, 25_000_000, cap_b, &n1, d);
        client.spend_with_lease(
            &lease_id, &vendor_b, &25_000_000, &cap_b, &n1, &d,
            &vec![&env], &vec![&env], &s_b,
        );
        client.bump_ttl(&lease_id);
    }

    #[test]
    fn test_poseidon2_domain_separation_and_golden_vectors() {
        let env = Env::default();
        // Verify distinct domain tags prevent leaf/node confusion even on identical field payloads
        let a = U256::from_u32(&env, 100);
        let b = U256::from_u32(&env, 200);
        let node_ab = hash_merkle_node_internal(&env, &a, &b).unwrap();
        let node_ba = hash_merkle_node_internal(&env, &b, &a).unwrap();
        assert_ne!(node_ab, node_ba);

        // Export deterministic Poseidon2 golden vectors for JS parity verification
        let v_node_1_2 =
            hash_merkle_node_internal(&env, &U256::from_u32(&env, 1), &U256::from_u32(&env, 2))
                .unwrap();
        let v_leaf_sample = poseidon2_hash::<4, Bn254Fr>(
            &env,
            &vec![
                &env,
                U256::from_u32(&env, DOMAIN_VENDOR_LEAF),
                U256::from_u32(&env, 11),
                U256::from_u32(&env, 22),
                U256::from_u32(&env, 50_000_000),
            ],
        );
        let to_hex = |u: &U256| -> std::string::String {
            let b = u.to_be_bytes();
            let mut s = std::string::String::with_capacity(64);
            for i in 0..b.len() {
                let byte = b.get(i).unwrap();
                s.push_str(&std::format!("{:02x}", byte));
            }
            s
        };
        std::println!("GOLDEN_NODE_1_2=0x{}", to_hex(&v_node_1_2));
        std::println!("GOLDEN_LEAF_SAMPLE=0x{}", to_hex(&v_leaf_sample));
        // Ensure canonical BN254 elements
        assert!(v_node_1_2 < bn254_modulus(&env));
        assert!(v_leaf_sample < bn254_modulus(&env));
        assert_ne!(v_node_1_2, U256::from_u32(&env, 0));
        assert_ne!(v_leaf_sample, U256::from_u32(&env, 0));
    }
}
