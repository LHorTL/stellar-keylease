import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Address, nativeToScVal, xdr } from '@stellar/stellar-sdk';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PARAMS = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'poseidon2_params_bn254_t4.json'), 'utf8'),
);

export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

export const DOMAIN_VENDOR_LEAF = 1n;
export const DOMAIN_MERKLE_NODE = 2n;
export const DOMAIN_RECEIPT = 3n;
export const SPEND_DOMAIN_PREFIX = Buffer.from('KEYLEASE_SPEND_V1', 'ascii');

const M_DIAG = PARAMS.m_diag.map((h) => BigInt(h));
const RC = PARAMS.rc.map((row) => row.map((h) => BigInt(h)));
const ROUNDS_F_HALF = PARAMS.rounds_f / 2; // 4
const ROUNDS_P = PARAMS.rounds_p; // 56
const TOTAL_ROUNDS = PARAMS.rounds_f + PARAMS.rounds_p; // 64
const RATE = 3; // T=4, capacity=1

function mod(a) {
  const r = a % BN254_FR_MODULUS;
  return r >= 0n ? r : r + BN254_FR_MODULUS;
}

function add(a, b) {
  const s = a + b;
  return s >= BN254_FR_MODULUS ? s - BN254_FR_MODULUS : s;
}

function mul(a, b) {
  return (a * b) % BN254_FR_MODULUS;
}

function sbox5(x) {
  const x2 = mul(x, x);
  const x4 = mul(x2, x2);
  return mul(x4, x);
}

/** Exact Poseidon2 matmul_m4 matching soroban-env-host 30.0.1 Section 5.1 */
function matmulExternal4(s) {
  const t0 = add(s[0], s[1]);
  const t1 = add(s[2], s[3]);
  const t2 = add(add(s[1], s[1]), t1);
  const t3 = add(add(s[3], s[3]), t0);
  const t1x2 = add(t1, t1);
  const t4 = add(add(t1x2, t1x2), t3);
  const t0x2 = add(t0, t0);
  const t5 = add(add(t0x2, t0x2), t2);
  const t6 = add(t3, t5);
  const t7 = add(t2, t4);
  s[0] = t6;
  s[1] = t5;
  s[2] = t7;
  s[3] = t4;
}

/** Exact Poseidon2 matmul_internal for T=4 matching soroban-env-host 30.0.1 */
function matmulInternal4(s) {
  const sum = add(add(s[0], s[1]), add(s[2], s[3]));
  for (let i = 0; i < 4; i++) {
    s[i] = add(mul(s[i], M_DIAG[i]), sum);
  }
}

export function poseidon2PermutationT4(inputState) {
  if (inputState.length !== 4) {
    throw new Error(`Expected state length 4, got ${inputState.length}`);
  }
  const s = inputState.map((v) => {
    const b = BigInt(v);
    if (b < 0n || b >= BN254_FR_MODULUS) {
      throw new Error('Non-canonical BN254 field element');
    }
    return b;
  });

  matmulExternal4(s);

  for (let r = 0; r < ROUNDS_F_HALF; r++) {
    for (let i = 0; i < 4; i++) {
      s[i] = sbox5(add(s[i], RC[r][i]));
    }
    matmulExternal4(s);
  }

  const pEnd = ROUNDS_F_HALF + ROUNDS_P;
  for (let r = ROUNDS_F_HALF; r < pEnd; r++) {
    s[0] = sbox5(add(s[0], RC[r][0]));
    matmulInternal4(s);
  }

  for (let r = pEnd; r < TOTAL_ROUNDS; r++) {
    for (let i = 0; i < 4; i++) {
      s[i] = sbox5(add(s[i], RC[r][i]));
    }
    matmulExternal4(s);
  }

  return s;
}

/**
 * Exact Noir / soroban-poseidon 30.0.0 Poseidon2Sponge<4, Bn254Fr>::compute_hash
 */
export function poseidon2HashT4(inputs) {
  const vals = inputs.map((v) => {
    const b = BigInt(v);
    if (b < 0n || b >= BN254_FR_MODULUS) {
      throw new Error(`Input exceeds BN254 modulus: ${b.toString(16)}`);
    }
    return b;
  });

  const iv = BigInt(vals.length) << 64n;
  let state = [0n, 0n, 0n, iv];

  let idx = 0;
  for (let i = 0; i < vals.length; i++) {
    if (idx === RATE) {
      state = poseidon2PermutationT4(state);
      idx = 0;
    }
    state[idx] = add(state[idx], vals[i]);
    idx += 1;
  }

  state = poseidon2PermutationT4(state);
  return state[0];
}

export function u256ToHex(val) {
  return '0x' + BigInt(val).toString(16).padStart(64, '0');
}

export function u256ToScVal(val) {
  return nativeToScVal(BigInt(val), { type: 'u256' });
}

export function bytes32ToFieldHalves(buf) {
  if (buf.length !== 32) {
    throw new Error(`Expected 32 bytes, got ${buf.length}`);
  }
  const hi = BigInt('0x' + Buffer.from(buf.subarray(0, 16)).toString('hex'));
  const lo = BigInt('0x' + Buffer.from(buf.subarray(16, 32)).toString('hex'));
  return [hi, lo];
}

/** Exact match for Rust `env.crypto().sha256(&addr.to_xdr(&env))` (ScVal::Address XDR!) */
export function addressXdrSha256(addressStr) {
  const scValBytes = Address.fromString(addressStr).toScVal().toXDR();
  return crypto.createHash('sha256').update(scValBytes).digest();
}

export function computeVendorLeaf(recipientStr, vendorCapStroops) {
  const cap = BigInt(vendorCapStroops);
  if (cap <= 0n) throw new Error('vendorCapStroops must be > 0');
  const [addrHi, addrLo] = bytes32ToFieldHalves(addressXdrSha256(recipientStr));
  return poseidon2HashT4([DOMAIN_VENDOR_LEAF, addrHi, addrLo, cap]);
}

export function computeMerkleNode(left, right) {
  return poseidon2HashT4([DOMAIN_MERKLE_NODE, BigInt(left), BigInt(right)]);
}

export function computeReceiptCommitment({
  leaseId,
  recipient,
  amountStroops,
  invoiceNullifierBuf,
}) {
  const amt = BigInt(amountStroops);
  if (amt <= 0n) throw new Error('amountStroops must be > 0');
  const [addrHi, addrLo] = bytes32ToFieldHalves(addressXdrSha256(recipient));
  const [nullHi, nullLo] = bytes32ToFieldHalves(Buffer.from(invoiceNullifierBuf));
  return poseidon2HashT4([
    DOMAIN_RECEIPT,
    BigInt(leaseId),
    addrHi,
    addrLo,
    amt,
    nullHi,
    nullLo,
  ]);
}

/**
 * Build a balanced power-of-2 BN254 Poseidon2 Merkle tree over vendor policies:
 * vendors = [{ address: "G...", capStroops: 50000000n, label?: "..." }, ...]
 */
export function buildVendorMerkleTree(vendors) {
  if (!Array.isArray(vendors) || vendors.length === 0) {
    throw new Error('At least 1 vendor is required');
  }
  const leaves = vendors.map((v) => computeVendorLeaf(v.address, v.capStroops));
  let size = 1;
  let depth = 0;
  while (size < leaves.length) {
    size *= 2;
    depth += 1;
  }
  if (depth > 16) throw new Error('Tree depth exceeds MAX_MERKLE_DEPTH (16)');

  // Pad remaining slots with deterministic zero-leaf sentinel (last leaf repeated cleanly)
  const padded = leaves.slice();
  while (padded.length < size) {
    padded.push(leaves[leaves.length - 1]);
  }

  const layers = [padded];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(computeMerkleNode(prev[i], prev[i + 1]));
    }
    layers.push(next);
  }

  const root = layers[layers.length - 1][0];

  function getProof(index) {
    if (index < 0 || index >= vendors.length) {
      throw new Error(`Vendor index out of range: ${index}`);
    }
    const siblings = [];
    const pathBits = []; // true => sibling is on the right (node is left child)
    let idx = index;
    for (let lvl = 0; lvl < depth; lvl++) {
      const isLeft = idx % 2 === 0;
      const sibIdx = isLeft ? idx + 1 : idx - 1;
      siblings.push(layers[lvl][sibIdx]);
      pathBits.push(isLeft);
      idx = Math.floor(idx / 2);
    }
    return {
      vendor: vendors[index],
      leaf: leaves[index],
      siblings,
      pathBits,
      root,
      depth,
    };
  }

  return { root, depth, leaves, layers, getProof };
}

export function verifyVendorProofLocal({ recipient, vendorCapStroops, siblings, pathBits, root }) {
  if (siblings.length !== pathBits.length) return false;
  let cur = computeVendorLeaf(recipient, vendorCapStroops);
  for (let i = 0; i < siblings.length; i++) {
    cur = pathBits[i]
      ? computeMerkleNode(cur, siblings[i])
      : computeMerkleNode(siblings[i], cur);
  }
  return cur === BigInt(root);
}

function u64Be(val) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(val));
  return b;
}

function i128Be(val) {
  let n = BigInt(val);
  if (n < 0n) n = (1n << 128n) + n;
  const b = Buffer.alloc(16);
  b.writeBigUInt64BE((n >> 64n) & 0xffffffffffffffffn, 0);
  b.writeBigUInt64BE(n & 0xffffffffffffffffn, 8);
  return b;
}

/**
 * Exact 193-byte canonical domain-separated spend intent digest matching Rust `compute_spend_digest`.
 */
export function computeSpendDigest({
  networkPassphrase,
  contractId,
  leaseId,
  recipient,
  amountStroops,
  vendorCapStroops,
  invoiceNullifierBuf,
  intentDeadline,
}) {
  const networkId = crypto.createHash('sha256').update(networkPassphrase, 'utf8').digest();
  const contractHash = addressXdrSha256(contractId);
  const recipientHash = addressXdrSha256(recipient);
  const nullBuf = Buffer.from(invoiceNullifierBuf);
  if (nullBuf.length !== 32) throw new Error('invoiceNullifierBuf must be 32 bytes');

  const payload = Buffer.concat([
    SPEND_DOMAIN_PREFIX, // 17B
    networkId, // 32B
    contractHash, // 32B
    u64Be(leaseId), // 8B
    recipientHash, // 32B
    i128Be(amountStroops), // 16B
    i128Be(vendorCapStroops), // 16B
    nullBuf, // 32B
    u64Be(intentDeadline), // 8B
  ]);
  return crypto.createHash('sha256').update(payload).digest();
}

/** Sign 32-byte digest with Stellar Ed25519 Keypair (matches env.crypto().ed25519_verify) */
export function signSpendDigest(agentKeypair, digestBuf) {
  return Buffer.from(agentKeypair.sign(Buffer.from(digestBuf)));
}

export function extractU256FromScVal(scval) {
  const parts = scval.u256();
  return (
    (BigInt(parts.hiHi().toString()) << 192n) |
    (BigInt(parts.hiLo().toString()) << 128n) |
    (BigInt(parts.loHi().toString()) << 64n) |
    BigInt(parts.loLo().toString())
  );
}

export { xdr };
