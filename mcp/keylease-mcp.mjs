#!/usr/bin/env node
/**
 * KeyLease Model Context Protocol (MCP) Server — Stellar Protocol 30 Agent Treasury Interface
 *
 * Exposes 6 deterministic tools for AI agents to inspect lease caps, verify x402 invoices,
 * build native BN254 Poseidon2 vendor Merkle proofs, sign scoped Ed25519 spend intents,
 * and verify selective-disclosure receipts on Stellar Testnet.
 *
 * Usage:
 *   node mcp/keylease-mcp.mjs              # stdio JSON-RPC MCP server
 *   node mcp/keylease-mcp.mjs --self-test  # offline protocol + crypto self-test
 */
import readline from 'node:readline';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Account,
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  rpc as SorobanRpc,
} from '@stellar/stellar-sdk';
import {
  buildVendorMerkleTree,
  computeReceiptCommitment,
  computeSpendDigest,
  signSpendDigest,
  u256ToHex,
  verifyVendorProofLocal,
} from '../shared/poseidon2_bn254.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEPLOYMENT_PATH = path.join(__dirname, '..', 'web', 'public', 'deployment.json');
const ZERO_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

function parseHex32(hexStr, fieldName = 'invoiceNullifierHex') {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(`${fieldName} must be a 32-byte (64-char) hex string`);
  }
  return { cleanHex: clean.toLowerCase(), buf: Buffer.from(clean, 'hex') };
}

function loadDeploymentDefault() {
  try {
    if (fs.existsSync(DEPLOYMENT_PATH)) {
      return JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, 'utf8'));
    }
  } catch {
    // ignore
  }
  return {};
}

const TOOLS = [
  {
    name: 'keylease_vault_status',
    description: 'Query live Stellar Testnet KeyLease vault balance, pause state, total spent, and lease count.',
    inputSchema: {
      type: 'object',
      properties: {
        contractId: { type: 'string', description: 'Deployed Soroban KeyLease contract C-address (defaults to deployment.json)' },
        rpcUrl: { type: 'string', description: 'Soroban RPC URL (defaults to https://soroban-testnet.stellar.org)' },
      },
    },
  },
  {
    name: 'keylease_get_lease',
    description: 'Fetch a scoped agent lease policy (caps, epoch budget, expiry, Poseidon2 vendor_root, revoked flag) from Stellar Testnet.',
    inputSchema: {
      type: 'object',
      required: ['leaseId'],
      properties: {
        leaseId: { type: 'integer', minimum: 1 },
        contractId: { type: 'string' },
        rpcUrl: { type: 'string' },
      },
    },
  },
  {
    name: 'keylease_check_budget',
    description: 'Pre-flight check whether a proposed spend amount fits per-tx cap, vendor cap, rolling epoch budget, and lease expiry before touching the chain.',
    inputSchema: {
      type: 'object',
      required: ['amountStroops', 'vendorCapStroops', 'perTxCapStroops', 'epochCapStroops', 'epochSpentStroops'],
      properties: {
        amountStroops: { type: 'string' },
        vendorCapStroops: { type: 'string' },
        perTxCapStroops: { type: 'string' },
        epochCapStroops: { type: 'string' },
        epochSpentStroops: { type: 'string' },
        createdAt: { type: 'integer', description: 'Optional lease created_at unix timestamp for rolling-epoch calculation' },
        epochSecs: { type: 'integer', description: 'Optional epoch duration in seconds' },
        epochIndex: { type: 'integer', description: 'Optional stored lease epoch_index' },
        expiresAt: { type: 'integer', description: 'Optional lease expires_at unix timestamp' },
        nowSec: { type: 'integer', description: 'Optional current unix timestamp (defaults to Date.now()/1000)' },
        revoked: { type: 'boolean' },
        paused: { type: 'boolean' },
      },
    },
  },
  {
    name: 'keylease_build_merkle_proof',
    description: 'Build a Soroban Protocol 30 bit-exact BN254 Poseidon2 vendor allowlist Merkle root and inclusion proof.',
    inputSchema: {
      type: 'object',
      required: ['vendors', 'targetIndex'],
      properties: {
        vendors: {
          type: 'array',
          items: {
            type: 'object',
            required: ['address', 'capStroops'],
            properties: {
              address: { type: 'string' },
              capStroops: { type: 'string' },
              label: { type: 'string' },
            },
          },
        },
        targetIndex: { type: 'integer', minimum: 0 },
      },
    },
  },
  {
    name: 'keylease_sign_spend_intent',
    description: 'Compute the canonical 193-byte domain-separated spend digest and sign it with a scoped agent Ed25519 secret seed (no treasury custody needed).',
    inputSchema: {
      type: 'object',
      required: ['leaseId', 'recipient', 'amountStroops', 'vendorCapStroops', 'invoiceNullifierHex', 'intentDeadline', 'agentSecret'],
      properties: {
        networkPassphrase: { type: 'string' },
        contractId: { type: 'string', description: 'Optional override; falls back to KEYLEASE_CONTRACT_ID env or deployment.json' },
        leaseId: { type: 'integer', minimum: 1 },
        recipient: { type: 'string' },
        amountStroops: { type: 'string' },
        vendorCapStroops: { type: 'string' },
        invoiceNullifierHex: { type: 'string' },
        intentDeadline: { type: 'integer' },
        agentSecret: { type: 'string', description: 'Scoped Ed25519 agent S-secret key (never the owner treasury key)' },
      },
    },
  },
  {
    name: 'keylease_verify_receipt',
    description: 'Compute the BN254 Poseidon2 selective-disclosure receipt commitment locally and optionally verify it against Stellar Testnet RPC.',
    inputSchema: {
      type: 'object',
      required: ['leaseId', 'recipient', 'amountStroops', 'invoiceNullifierHex'],
      properties: {
        leaseId: { type: 'integer', minimum: 1 },
        recipient: { type: 'string' },
        amountStroops: { type: 'string' },
        invoiceNullifierHex: { type: 'string' },
        contractId: { type: 'string' },
        rpcUrl: { type: 'string' },
        checkOnChain: { type: 'boolean' },
      },
    },
  },
];

async function simulateView({ rpcUrl, contractId, method, args = [] }) {
  const server = new SorobanRpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith('http://') });
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(new Account(ZERO_ACCOUNT, '0'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation error: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

function serializeBigInt(obj) {
  return JSON.parse(
    JSON.stringify(obj, (_, v) => {
      if (typeof v === 'bigint') return v.toString();
      if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.from(v).toString('hex');
      return v;
    }),
  );
}

export async function handleToolCall(name, args = {}) {
  const dep = loadDeploymentDefault();
  const rpcUrl = args.rpcUrl || process.env.STELLAR_RPC_URL || dep.rpcUrl || 'https://soroban-testnet.stellar.org';
  const contractId = args.contractId || process.env.KEYLEASE_CONTRACT_ID || dep.contractId;

  switch (name) {
    case 'keylease_vault_status': {
      if (!contractId) throw new Error('contractId required');
      const status = await simulateView({ rpcUrl, contractId, method: 'get_vault' });
      return serializeBigInt({ contractId, rpcUrl, status });
    }
    case 'keylease_get_lease': {
      if (!contractId) throw new Error('contractId required');
      const lease = await simulateView({
        rpcUrl,
        contractId,
        method: 'get_lease',
        args: [nativeToScVal(BigInt(args.leaseId), { type: 'u64' })],
      });
      return serializeBigInt({ contractId, lease });
    }
    case 'keylease_check_budget': {
      const amount = BigInt(args.amountStroops);
      const vendorCap = BigInt(args.vendorCapStroops);
      const perTxCap = BigInt(args.perTxCapStroops);
      const epochCap = BigInt(args.epochCapStroops);
      const rawEpochSpent = BigInt(args.epochSpentStroops);
      const nowSec = typeof args.nowSec === 'number' ? args.nowSec : Math.floor(Date.now() / 1000);

      let effectiveEpochSpent = rawEpochSpent;
      let rolledOver = false;
      if (
        typeof args.createdAt === 'number' &&
        typeof args.epochSecs === 'number' &&
        args.epochSecs > 0 &&
        typeof args.epochIndex === 'number'
      ) {
        const currentEpoch = Math.floor(Math.max(0, nowSec - args.createdAt) / args.epochSecs);
        if (currentEpoch > args.epochIndex) {
          effectiveEpochSpent = 0n;
          rolledOver = true;
        }
      }

      const reasons = [];
      if (args.paused) reasons.push('VaultPaused');
      if (args.revoked) reasons.push('LeaseRevoked');
      if (typeof args.expiresAt === 'number' && nowSec >= args.expiresAt) reasons.push('LeaseExpired');
      if (amount <= 0n) reasons.push('InvalidAmount');
      if (amount > perTxCap) reasons.push('ExceedsPerTxCap');
      if (amount > vendorCap) reasons.push('ExceedsVendorCap');
      if (effectiveEpochSpent + amount > epochCap) reasons.push('ExceedsEpochCap');
      const remaining = epochCap - effectiveEpochSpent;
      return {
        eligible: reasons.length === 0,
        reasons,
        epochRolledOver: rolledOver,
        effectiveEpochSpentStroops: effectiveEpochSpent.toString(),
        remainingEpochStroops: (remaining > 0n ? remaining : 0n).toString(),
      };
    }
    case 'keylease_build_merkle_proof': {
      const tree = buildVendorMerkleTree(args.vendors);
      const proof = tree.getProof(args.targetIndex);
      return {
        depth: proof.depth,
        rootHex: u256ToHex(proof.root),
        leafHex: u256ToHex(proof.leaf),
        siblingsHex: proof.siblings.map(u256ToHex),
        pathBits: proof.pathBits,
        verifiedLocally: verifyVendorProofLocal({
          recipient: proof.vendor.address,
          vendorCapStroops: proof.vendor.capStroops,
          siblings: proof.siblings,
          pathBits: proof.pathBits,
          root: proof.root,
        }),
      };
    }
    case 'keylease_sign_spend_intent': {
      if (!contractId) throw new Error('contractId required (pass argument, set KEYLEASE_CONTRACT_ID, or run deploy)');
      const kp = Keypair.fromSecret(args.agentSecret);
      const { buf: nullBuf } = parseHex32(args.invoiceNullifierHex);
      const digest = computeSpendDigest({
        networkPassphrase: args.networkPassphrase || Networks.TESTNET,
        contractId,
        leaseId: args.leaseId,
        recipient: args.recipient,
        amountStroops: BigInt(args.amountStroops),
        vendorCapStroops: BigInt(args.vendorCapStroops),
        invoiceNullifierBuf: nullBuf,
        intentDeadline: Number(args.intentDeadline),
      });
      const sig = signSpendDigest(kp, digest);
      return {
        agentPublicKeyHex: Buffer.from(kp.rawPublicKey()).toString('hex'),
        digestHex: digest.toString('hex'),
        signatureHex: sig.toString('hex'),
      };
    }
    case 'keylease_verify_receipt': {
      const { cleanHex, buf: nullBuf } = parseHex32(args.invoiceNullifierHex);
      const commitment = computeReceiptCommitment({
        leaseId: args.leaseId,
        recipient: args.recipient,
        amountStroops: BigInt(args.amountStroops),
        invoiceNullifierBuf: nullBuf,
      });
      const out = {
        leaseId: args.leaseId,
        recipient: args.recipient,
        amountStroops: String(args.amountStroops),
        invoiceNullifierHex: cleanHex,
        expectedCommitmentHex: u256ToHex(commitment),
      };
      if (args.checkOnChain) {
        if (!contractId) throw new Error('contractId required when checkOnChain=true');
        const verified = await simulateView({
          rpcUrl,
          contractId,
          method: 'verify_receipt',
          args: [
            nativeToScVal(BigInt(args.leaseId), { type: 'u64' }),
            new Address(args.recipient).toScVal(),
            nativeToScVal(BigInt(args.amountStroops), { type: 'i128' }),
            nativeToScVal(nullBuf, { type: 'bytes' }),
          ],
        });
        out.verifiedOnChain = Boolean(verified);
      }
      return out;
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

async function handleJsonRpc(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'keylease-stellar-mcp', version: '1.0.0' },
      },
    };
  }
  if (method === 'notifications/initialized') {
    return null;
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    try {
      const data = await handleToolCall(params.name, params.arguments || {});
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: String(err?.message || err) }) }],
        },
      };
    }
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

async function runSelfTest() {
  const initRes = await handleJsonRpc({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  if (initRes.result.serverInfo.name !== 'keylease-stellar-mcp') {
    throw new Error('initialize failed');
  }
  const listRes = await handleJsonRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  if (listRes.result.tools.length !== 6) {
    throw new Error(`Expected 6 tools, got ${listRes.result.tools.length}`);
  }

  const v1 = Keypair.random().publicKey();
  const v2 = Keypair.random().publicKey();
  const agent = Keypair.random();

  const proofRes = await handleToolCall('keylease_build_merkle_proof', {
    vendors: [
      { address: v1, capStroops: '50000000', label: 'Vendor A' },
      { address: v2, capStroops: '20000000', label: 'Vendor B' },
    ],
    targetIndex: 0,
  });
  if (!proofRes.verifiedLocally || proofRes.depth !== 1) {
    throw new Error('Merkle proof self-test failed');
  }

  const budgetOk = await handleToolCall('keylease_check_budget', {
    amountStroops: '40000000',
    vendorCapStroops: '50000000',
    perTxCapStroops: '50000000',
    epochCapStroops: '120000000',
    epochSpentStroops: '0',
  });
  const budgetDeny = await handleToolCall('keylease_check_budget', {
    amountStroops: '60000000',
    vendorCapStroops: '50000000',
    perTxCapStroops: '50000000',
    epochCapStroops: '120000000',
    epochSpentStroops: '0',
  });
  if (!budgetOk.eligible || budgetDeny.eligible || !budgetDeny.reasons.includes('ExceedsPerTxCap')) {
    throw new Error('Budget check self-test failed');
  }

  const budgetExpired = await handleToolCall('keylease_check_budget', {
    amountStroops: '10000000',
    vendorCapStroops: '50000000',
    perTxCapStroops: '50000000',
    epochCapStroops: '120000000',
    epochSpentStroops: '120000000',
    createdAt: 1_000,
    epochSecs: 3600,
    epochIndex: 0,
    expiresAt: 4_000,
    nowSec: 5_000,
  });
  if (budgetExpired.eligible || !budgetExpired.reasons.includes('LeaseExpired') || !budgetExpired.epochRolledOver) {
    throw new Error('Budget expiry/rollover self-test failed');
  }

  const nullHex = crypto.createHash('sha256').update('SELF-TEST-INV-1').digest('hex');
  const signed = await handleToolCall('keylease_sign_spend_intent', {
    contractId: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4',
    leaseId: 1,
    recipient: v1,
    amountStroops: '40000000',
    vendorCapStroops: '50000000',
    invoiceNullifierHex: `0x${nullHex}`,
    intentDeadline: 1_800_000_000,
    agentSecret: agent.secret(),
  });
  if (signed.signatureHex.length !== 128) {
    throw new Error('Sign intent self-test failed');
  }

  const rec = await handleToolCall('keylease_verify_receipt', {
    leaseId: 1,
    recipient: v1,
    amountStroops: '40000000',
    invoiceNullifierHex: nullHex,
  });
  if (!rec.expectedCommitmentHex.startsWith('0x') || rec.expectedCommitmentHex.length !== 66) {
    throw new Error('Receipt commitment self-test failed');
  }

  console.log(
    JSON.stringify({
      ok: true,
      server: 'keylease-stellar-mcp',
      tools: listRes.result.tools.map((t) => t.name),
      merkleRootHex: proofRes.rootHex,
      receiptCommitmentHex: rec.expectedCommitmentHex,
    }),
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv.includes('--self-test')) {
    runSelfTest().catch((e) => {
      console.error(e);
      process.exit(1);
    });
  } else {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on('line', async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const req = JSON.parse(trimmed);
        const resp = await handleJsonRpc(req);
        if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
      } catch (err) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err) } }) + '\n',
        );
      }
    });
  }
}
