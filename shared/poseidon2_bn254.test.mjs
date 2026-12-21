import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Keypair, Networks } from '@stellar/stellar-sdk';
import {
  BN254_FR_MODULUS,
  DOMAIN_VENDOR_LEAF,
  buildVendorMerkleTree,
  computeMerkleNode,
  computeReceiptCommitment,
  computeSpendDigest,
  poseidon2HashT4,
  signSpendDigest,
  u256ToHex,
  verifyVendorProofLocal,
} from './poseidon2_bn254.mjs';

// Golden vectors exported directly from `cargo test` running soroban-poseidon 30.0.0 / soroban-env-host 30.0.1
const RUST_GOLDEN_NODE_1_2 =
  '0x0c6044f7dd3b62c11a7b87bf99bbe423251dd5864d7ce0e763ef95fd799f0cb1';
const RUST_GOLDEN_LEAF_SAMPLE =
  '0x05d31196f96cbe70696f7ac0239079d31d1bb5f8b4e6edfe389df1653406717a';

test('bit-exact parity with soroban-poseidon 30.0.0 Rust golden vectors', () => {
  const node12 = computeMerkleNode(1n, 2n);
  assert.equal(u256ToHex(node12), RUST_GOLDEN_NODE_1_2);

  const leafSample = poseidon2HashT4([DOMAIN_VENDOR_LEAF, 11n, 22n, 50_000_000n]);
  assert.equal(u256ToHex(leafSample), RUST_GOLDEN_LEAF_SAMPLE);
});

test('non-canonical BN254 inputs are rejected', () => {
  assert.throws(() => poseidon2HashT4([BN254_FR_MODULUS]), /exceeds BN254 modulus/);
  assert.throws(() => computeMerkleNode(1n, BN254_FR_MODULUS + 5n), /exceeds BN254 modulus/);
});

test('multi-vendor BN254 Poseidon2 Merkle proofs verify and reject tampering', () => {
  const v1 = Keypair.random().publicKey();
  const v2 = Keypair.random().publicKey();
  const v3 = Keypair.random().publicKey();
  const rogue = Keypair.random().publicKey();

  const tree = buildVendorMerkleTree([
    { address: v1, capStroops: 50_000_000n },
    { address: v2, capStroops: 20_000_000n },
    { address: v3, capStroops: 10_000_000n },
  ]);
  assert.equal(tree.depth, 2);

  for (let i = 0; i < 3; i++) {
    const p = tree.getProof(i);
    assert.equal(
      verifyVendorProofLocal({
        recipient: p.vendor.address,
        vendorCapStroops: p.vendor.capStroops,
        siblings: p.siblings,
        pathBits: p.pathBits,
        root: tree.root,
      }),
      true,
    );
  }

  // Tampered vendor address rejected
  const p0 = tree.getProof(0);
  assert.equal(
    verifyVendorProofLocal({
      recipient: rogue,
      vendorCapStroops: p0.vendor.capStroops,
      siblings: p0.siblings,
      pathBits: p0.pathBits,
      root: tree.root,
    }),
    false,
  );

  // Inflated vendor cap rejected
  assert.equal(
    verifyVendorProofLocal({
      recipient: v1,
      vendorCapStroops: 50_000_001n,
      siblings: p0.siblings,
      pathBits: p0.pathBits,
      root: tree.root,
    }),
    false,
  );
});

test('fixed-length spend digest & Ed25519 signature + receipt commitment', () => {
  const agent = Keypair.random();
  const recipient = Keypair.random().publicKey();
  const contractId = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4';
  const nullifier = crypto.createHash('sha256').update('INV-001').digest();

  const digest = computeSpendDigest({
    networkPassphrase: Networks.TESTNET,
    contractId,
    leaseId: 1,
    recipient,
    amountStroops: 40_000_000n,
    vendorCapStroops: 50_000_000n,
    invoiceNullifierBuf: nullifier,
    intentDeadline: 1_800_000_000,
  });
  assert.equal(digest.length, 32);

  const sig = signSpendDigest(agent, digest);
  assert.equal(sig.length, 64);
  assert.equal(agent.verify(digest, sig), true);

  const commit1 = computeReceiptCommitment({
    leaseId: 1,
    recipient,
    amountStroops: 40_000_000n,
    invoiceNullifierBuf: nullifier,
  });
  const commit2 = computeReceiptCommitment({
    leaseId: 1,
    recipient,
    amountStroops: 40_000_001n,
    invoiceNullifierBuf: nullifier,
  });
  assert.notEqual(commit1, commit2);
});
