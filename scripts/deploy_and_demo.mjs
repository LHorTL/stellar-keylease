#!/usr/bin/env node
/**
 * KeyLease Live Stellar Testnet (Protocol 30) Deployment & End-to-End Verification Script.
 *
 * Executes 8 real on-chain Testnet transactions:
 *   1. Upload optimized keylease.wasm
 *   2. Deploy KeyLeaseContract instance
 *   3. init(owner, nativeXlmSac)
 *   4. deposit(owner, 100 XLM)
 *   5. grant_lease #1 ("x402bot", BN254 Poseidon2 private vendor allowlist root, depth=1)
 *   6. grant_lease #2 ("revoketest", same allowlist root, depth=1)
 *   7. Live x402 HTTP 402 -> Relayer spend_with_lease (4 XLM to Vendor A) -> On-Chain verify_receipt -> HTTP 200 OK
 *   8. revoke_lease #2 (instant 1-TX owner kill-switch)
 *
 * Also verifies live Testnet Poseidon2 & Spend Digest parity and pre-verifies 5 live adversarial
 * `simulateTransaction` guardrail probes for the zero-wallet Web Console (`web/public/deployment.json`).
 *
 * Security invariant: uses fresh disposable Testnet keypairs and NEVER writes any secret seed (`S...`)
 * to disk.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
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
  u256ToScVal,
} from '../shared/poseidon2_bn254.mjs';
import {
  createX402VendorServer,
  verifyReceiptOnChain,
} from './x402_vendor_server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const WASM_PATH = path.join(ROOT_DIR, 'artifacts', 'keylease.wasm');
const OUT_PATH = path.join(ROOT_DIR, 'web', 'public', 'deployment.json');

const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = process.env.STELLAR_FRIENDBOT_URL || 'https://friendbot.stellar.org';
const NETWORK_PASSPHRASE = Networks.TESTNET;
const ZERO_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
const DEADLINE_SENTINEL = 0x000000005a5a5a5an;

const server = new SorobanRpc.Server(RPC_URL, { allowHttp: RPC_URL.startsWith('http://') });

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function expertTxUrl(hash) {
  return `https://stellar.expert/explorer/testnet/tx/${hash}`;
}

function expertContractUrl(id) {
  return `https://stellar.expert/explorer/testnet/contract/${id}`;
}

function expertAccountUrl(addr) {
  return `https://stellar.expert/explorer/testnet/account/${addr}`;
}

async function fundWithFriendbot(publicKey, label) {
  for (let attempt = 1; attempt <= 4; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`);
    if (res.ok) {
      console.log(`  [Friendbot] Funded ${label}: ${publicKey}`);
      return;
    }
    const body = await res.text().catch(() => '');
    if (body.includes('createAccountAlreadyExist')) {
      console.log(`  [Friendbot] Already funded ${label}: ${publicKey}`);
      return;
    }
    if (attempt === 4) {
      throw new Error(`Friendbot failed for ${label} (${res.status}): ${body.slice(0, 200)}`);
    }
    await sleep(1500 * attempt);
  }
}

async function submitAndConfirm(signerKeypair, operation, label) {
  const source = await server.getAccount(signerKeypair.publicKey());
  const tx = new TransactionBuilder(source, {
    fee: '1000000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(180)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`[${label}] Simulation failed: ${sim.error}`);
  }

  const prepared = SorobanRpc.assembleTransaction(tx, sim).build();
  prepared.sign(signerKeypair);

  const sendRes = await server.sendTransaction(prepared);
  if (sendRes.status === 'ERROR') {
    throw new Error(`[${label}] sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult || sendRes)}`);
  }

  const hash = sendRes.hash;
  for (let i = 0; i < 60; i++) {
    const polled = await server.getTransaction(hash);
    if (polled.status === 'SUCCESS') {
      const retval = polled.returnValue ? scValToNative(polled.returnValue) : null;
      console.log(`  [TX OK] ${label} | ledger=${polled.ledger} | hash=${hash}`);
      return {
        label,
        hash,
        ledger: polled.ledger,
        createdAt: polled.createdAt ? Number(polled.createdAt) : Math.floor(Date.now() / 1000),
        returnValue: retval,
        rawReturnValue: polled.returnValue || null,
        explorerUrl: expertTxUrl(hash),
        cost: sim.cost || null,
      };
    }
    if (polled.status === 'FAILED') {
      throw new Error(`[${label}] TX FAILED on-chain (${hash}): ${JSON.stringify(polled.resultXdr || polled)}`);
    }
    await sleep(1500);
  }
  throw new Error(`[${label}] Timed out waiting for TX ${hash}`);
}

function buildReadOnlyTxXdr(contractId, method, ...scVals) {
  const contract = new Contract(contractId);
  const dummy = new Account(ZERO_ACCOUNT, '0');
  const tx = new TransactionBuilder(dummy, {
    fee: '100',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...scVals))
    .setTimeout(0)
    .build();
  return tx.toXDR();
}

function buildPatchableSpendProbeXdr(contractId, params) {
  const contract = new Contract(contractId);
  const dummy = new Account(ZERO_ACCOUNT, '0');
  const tx = new TransactionBuilder(dummy, {
    fee: '100',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(
      contract.call(
        'spend_with_lease',
        nativeToScVal(BigInt(params.leaseId), { type: 'u64' }),
        new Address(params.recipient).toScVal(),
        nativeToScVal(BigInt(params.amountStroops), { type: 'i128' }),
        nativeToScVal(BigInt(params.vendorCapStroops), { type: 'i128' }),
        nativeToScVal(Buffer.from(params.invoiceNullifierHex, 'hex'), { type: 'bytes' }),
        nativeToScVal(DEADLINE_SENTINEL, { type: 'u64' }),
        nativeToScVal(params.proofSiblings.map((s) => u256ToScVal(s))),
        nativeToScVal(params.proofPathBits.map((b) => nativeToScVal(Boolean(b), { type: 'bool' }))),
        nativeToScVal(Buffer.from(params.agentSigHex, 'hex'), { type: 'bytes' }),
      ),
    )
    .setTimeout(0)
    .build();

  const xdrBuf = Buffer.from(tx.toXDR(), 'base64');
  const sentinelBuf = Buffer.alloc(8);
  sentinelBuf.writeBigUInt64BE(DEADLINE_SENTINEL);

  const firstIdx = xdrBuf.indexOf(sentinelBuf);
  if (firstIdx < 0) {
    throw new Error('DEADLINE_SENTINEL not found in encoded XDR');
  }
  const secondIdx = xdrBuf.indexOf(sentinelBuf, firstIdx + 1);
  if (secondIdx >= 0) {
    throw new Error('DEADLINE_SENTINEL appeared multiple times in encoded XDR');
  }

  return {
    txXdrBase64: xdrBuf.toString('base64'),
    deadlineByteOffset: firstIdx,
  };
}

function patchDeadlineInXdr(txXdrBase64, deadlineByteOffset, newDeadlineSec) {
  const buf = Buffer.from(txXdrBase64, 'base64');
  buf.writeBigUInt64BE(BigInt(newDeadlineSec), deadlineByteOffset);
  return buf.toString('base64');
}

async function simulateRawXdr(txXdrBase64) {
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'simulateTransaction',
      params: { transaction: txXdrBase64 },
    }),
  });
  const json = await res.json();
  if (json.error) {
    throw new Error(`RPC error: ${JSON.stringify(json.error)}`);
  }
  return json.result;
}

async function main() {
  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`Missing WASM artifact at ${WASM_PATH}. Build with stellar contract build first.`);
  }
  const wasm = fs.readFileSync(WASM_PATH);
  const wasmHash = crypto.createHash('sha256').update(wasm).digest();
  const wasmHashHex = wasmHash.toString('hex');

  console.log('=== KeyLease Live Stellar Testnet (Protocol 30) Deployment ===');
  const versionInfo = await server.getVersionInfo();
  const latestLedger = await server.getLatestLedger();
  console.log(
    `RPC: ${RPC_URL} | protocolVersion=${versionInfo.protocolVersion} | latestLedger=${latestLedger.sequence}`,
  );
  if (Number(versionInfo.protocolVersion) < 25) {
    throw new Error(`Expected Protocol >= 25 (Poseidon2), got ${versionInfo.protocolVersion}`);
  }

  // Fresh disposable Testnet accounts (NEVER reused on mainnet, NEVER saved to disk)
  const owner = Keypair.random();
  const relayer = Keypair.random();
  const vendorA = Keypair.random();
  const vendorB = Keypair.random();
  const rogueVendor = Keypair.random();
  const agentLease1 = Keypair.random();
  const agentLease2 = Keypair.random();

  console.log('\n[1/7] Funding disposable Testnet accounts via Friendbot...');
  await Promise.all([
    fundWithFriendbot(owner.publicKey(), 'Owner'),
    fundWithFriendbot(relayer.publicKey(), 'Relayer'),
    fundWithFriendbot(vendorA.publicKey(), 'Vendor A (DataFeed Pro)'),
    fundWithFriendbot(vendorB.publicKey(), 'Vendor B (Compute Node)'),
    fundWithFriendbot(rogueVendor.publicKey(), 'Rogue Vendor (Unapproved)'),
  ]);

  const txLog = [];

  console.log('\n[2/7] Uploading & deploying KeyLease Protocol 30 contract...');
  const txUpload = await submitAndConfirm(
    owner,
    Operation.uploadContractWasm({ wasm }),
    'upload_wasm',
  );
  txLog.push({ step: '1. Upload WASM', ...txUpload });

  const deploySalt = crypto.randomBytes(32);
  const txDeploy = await submitAndConfirm(
    owner,
    Operation.createCustomContract({
      address: new Address(owner.publicKey()),
      wasmHash,
      salt: deploySalt,
    }),
    'deploy_contract',
  );
  const contractId = String(txDeploy.returnValue);
  if (!contractId.startsWith('C')) {
    throw new Error(`Unexpected contractId: ${contractId}`);
  }
  console.log(`  >>> Deployed Contract ID: ${contractId}`);
  console.log(`  >>> Stellar Expert: ${expertContractUrl(contractId)}`);
  txLog.push({ step: '2. Deploy KeyLease Contract', ...txDeploy });

  const nativeXlmSac = Asset.native().contractId(NETWORK_PASSPHRASE);
  const contract = new Contract(contractId);

  console.log('\n[3/7] Initializing Vault & depositing 100 XLM (Native SAC)...');
  const txInit = await submitAndConfirm(
    owner,
    contract.call('init', new Address(owner.publicKey()).toScVal(), new Address(nativeXlmSac).toScVal()),
    'init_vault',
  );
  txLog.push({ step: '3. Initialize Vault (Native XLM SAC)', ...txInit });

  const depositStroops = 100_0000000n;
  const txDeposit = await submitAndConfirm(
    owner,
    contract.call(
      'deposit',
      new Address(owner.publicKey()).toScVal(),
      nativeToScVal(depositStroops, { type: 'i128' }),
    ),
    'deposit_100_xlm',
  );
  txLog.push({ step: '4. Deposit 100 XLM into Vault', ...txDeposit });

  console.log('\n[4/7] Building BN254 Poseidon2 private vendor Merkle tree & verifying live Testnet parity...');
  const vendors = [
    {
      label: 'DataFeed Pro API (x402)',
      address: vendorA.publicKey(),
      capStroops: 5_0000000n, // 5 XLM
    },
    {
      label: 'Compute Node API',
      address: vendorB.publicKey(),
      capStroops: 2_0000000n, // 2 XLM
    },
  ];
  const tree = buildVendorMerkleTree(vendors);
  const proofA = tree.getProof(0);
  const proofB = tree.getProof(1);

  // Live on-chain parity check via simulateTransaction
  const simLeafA = await server.simulateTransaction(
    new TransactionBuilder(new Account(ZERO_ACCOUNT, '0'), {
      fee: '100',
      networkPassphrase: NETWORK_PASSPHRASE,
    })
      .addOperation(
        contract.call(
          'compute_vendor_leaf',
          new Address(vendorA.publicKey()).toScVal(),
          nativeToScVal(vendors[0].capStroops, { type: 'i128' }),
        ),
      )
      .setTimeout(30)
      .build(),
  );
  if (SorobanRpc.Api.isSimulationError(simLeafA)) {
    throw new Error(`compute_vendor_leaf sim failed: ${simLeafA.error}`);
  }
  const onChainLeafA = BigInt(scValToNative(simLeafA.result.retval));
  if (onChainLeafA !== proofA.leaf) {
    throw new Error(`Poseidon2 leaf mismatch! onChain=${u256ToHex(onChainLeafA)} local=${u256ToHex(proofA.leaf)}`);
  }

  const simRoot = await server.simulateTransaction(
    new TransactionBuilder(new Account(ZERO_ACCOUNT, '0'), {
      fee: '100',
      networkPassphrase: NETWORK_PASSPHRASE,
    })
      .addOperation(
        contract.call('compute_merkle_node', u256ToScVal(proofA.leaf), u256ToScVal(proofB.leaf)),
      )
      .setTimeout(30)
      .build(),
  );
  if (SorobanRpc.Api.isSimulationError(simRoot)) {
    throw new Error(`compute_merkle_node sim failed: ${simRoot.error}`);
  }
  const onChainRoot = BigInt(scValToNative(simRoot.result.retval));
  if (onChainRoot !== tree.root) {
    throw new Error(`Poseidon2 root mismatch! onChain=${u256ToHex(onChainRoot)} local=${u256ToHex(tree.root)}`);
  }
  console.log(`  [Parity OK] Live Testnet BN254 Poseidon2 Root == Local JS Root: ${u256ToHex(tree.root)}`);

  const nowSec = Math.floor(Date.now() / 1000);
  const leaseExpiresAt = BigInt(nowSec + 30 * 86_400); // 30 days

  console.log('\n[5/7] Granting Lease #1 (Active x402 Agent) & Lease #2 (Kill-Switch Demo)...');
  const txGrant1 = await submitAndConfirm(
    owner,
    contract.call(
      'grant_lease',
      nativeToScVal('x402bot', { type: 'symbol' }),
      nativeToScVal(agentLease1.rawPublicKey(), { type: 'bytes' }),
      nativeToScVal(5_0000000n, { type: 'i128' }),
      nativeToScVal(12_0000000n, { type: 'i128' }),
      nativeToScVal(3600n, { type: 'u64' }),
      nativeToScVal(leaseExpiresAt, { type: 'u64' }),
      u256ToScVal(tree.root),
      nativeToScVal(tree.depth, { type: 'u32' }),
    ),
    'grant_lease_1',
  );
  const lease1Id = Number(txGrant1.returnValue);
  txLog.push({ step: '5. Grant Lease #1 (Active x402bot)', ...txGrant1 });

  const txGrant2 = await submitAndConfirm(
    owner,
    contract.call(
      'grant_lease',
      nativeToScVal('killdemo', { type: 'symbol' }),
      nativeToScVal(agentLease2.rawPublicKey(), { type: 'bytes' }),
      nativeToScVal(5_0000000n, { type: 'i128' }),
      nativeToScVal(10_0000000n, { type: 'i128' }),
      nativeToScVal(3600n, { type: 'u64' }),
      nativeToScVal(leaseExpiresAt, { type: 'u64' }),
      u256ToScVal(tree.root),
      nativeToScVal(tree.depth, { type: 'u32' }),
    ),
    'grant_lease_2',
  );
  const lease2Id = Number(txGrant2.returnValue);
  txLog.push({ step: '6. Grant Lease #2 (Kill-Switch Demo)', ...txGrant2 });

  console.log('\n[6/7] Running Live x402 (HTTP 402 -> Relayer Settle -> On-Chain Receipt -> HTTP 200 OK)...');
  const x402PriceStroops = 4_0000000n; // 4 XLM
  const invoiceId = 'INV-2026-X402-001';
  const invoiceSaltHex = crypto.randomBytes(16).toString('hex');
  const { server: x402Server } = createX402VendorServer({
    contractId,
    vendorAddress: vendorA.publicKey(),
    priceStroops: x402PriceStroops.toString(),
    invoiceId,
    invoiceSaltHex,
    rpcUrl: RPC_URL,
  });

  await new Promise((resolve) => x402Server.listen(0, '127.0.0.1', resolve));
  const { port } = x402Server.address();
  const endpointUrl = `http://127.0.0.1:${port}/api/premium-feed`;

  let x402Trace;
  let txSpend;
  let invoiceNullifierHex;
  let receiptCommitmentHex;
  try {
    // Step A: Unpaid request -> HTTP 402
    const unpaidRes = await fetch(endpointUrl);
    const unpaidBody = await unpaidRes.json();
    if (unpaidRes.status !== 402 || !unpaidBody.challenge) {
      throw new Error(`Expected HTTP 402 challenge, got ${unpaidRes.status}`);
    }
    invoiceNullifierHex = unpaidBody.challenge.invoiceNullifierHex;
    const invoiceNullifierBuf = Buffer.from(invoiceNullifierHex, 'hex');
    console.log(`  [x402 Step 1] GET /api/premium-feed -> HTTP 402 | invoice=${invoiceId} | nullifier=0x${invoiceNullifierHex.slice(0, 16)}...`);

    // Step B: Agent signs domain-separated Ed25519 spend intent
    const intentDeadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
    const digestBuf = computeSpendDigest({
      networkPassphrase: NETWORK_PASSPHRASE,
      contractId,
      leaseId: lease1Id,
      recipient: vendorA.publicKey(),
      amountStroops: x402PriceStroops,
      vendorCapStroops: vendors[0].capStroops,
      invoiceNullifierBuf,
      intentDeadline,
    });

    // Verify digest parity on live Testnet before signing
    const simDigest = await server.simulateTransaction(
      new TransactionBuilder(new Account(ZERO_ACCOUNT, '0'), {
        fee: '100',
        networkPassphrase: NETWORK_PASSPHRASE,
      })
        .addOperation(
          contract.call(
            'compute_spend_digest',
            nativeToScVal(BigInt(lease1Id), { type: 'u64' }),
            new Address(vendorA.publicKey()).toScVal(),
            nativeToScVal(x402PriceStroops, { type: 'i128' }),
            nativeToScVal(vendors[0].capStroops, { type: 'i128' }),
            nativeToScVal(invoiceNullifierBuf, { type: 'bytes' }),
            nativeToScVal(intentDeadline, { type: 'u64' }),
          ),
        )
        .setTimeout(30)
        .build(),
    );
    if (SorobanRpc.Api.isSimulationError(simDigest)) {
      throw new Error(`compute_spend_digest sim failed: ${simDigest.error}`);
    }
    const onChainDigest = Buffer.from(scValToNative(simDigest.result.retval));
    if (!onChainDigest.equals(digestBuf)) {
      throw new Error(`Spend digest mismatch! onChain=${onChainDigest.toString('hex')} local=${digestBuf.toString('hex')}`);
    }
    const agentSig = signSpendDigest(agentLease1, digestBuf);
    console.log(`  [x402 Step 2] Spend digest parity verified on Testnet & signed by Agent Ed25519 (Relayer submits!)`);

    // Step C: Permissionless Relayer submits live Testnet spend_with_lease
    txSpend = await submitAndConfirm(
      relayer,
      contract.call(
        'spend_with_lease',
        nativeToScVal(BigInt(lease1Id), { type: 'u64' }),
        new Address(vendorA.publicKey()).toScVal(),
        nativeToScVal(x402PriceStroops, { type: 'i128' }),
        nativeToScVal(vendors[0].capStroops, { type: 'i128' }),
        nativeToScVal(invoiceNullifierBuf, { type: 'bytes' }),
        nativeToScVal(intentDeadline, { type: 'u64' }),
        nativeToScVal(proofA.siblings.map((s) => u256ToScVal(s))),
        nativeToScVal(proofA.pathBits.map((b) => nativeToScVal(Boolean(b), { type: 'bool' }))),
        nativeToScVal(agentSig, { type: 'bytes' }),
      ),
      'x402_spend_4_xlm',
    );
    const localCommitment = computeReceiptCommitment({
      leaseId: lease1Id,
      recipient: vendorA.publicKey(),
      amountStroops: x402PriceStroops,
      invoiceNullifierBuf,
    });
    const onChainCommitment = BigInt(txSpend.returnValue);
    if (onChainCommitment !== localCommitment) {
      throw new Error(`Receipt commitment mismatch! onChain=${u256ToHex(onChainCommitment)} local=${u256ToHex(localCommitment)}`);
    }
    receiptCommitmentHex = u256ToHex(onChainCommitment);
    txLog.push({ step: '7. x402 Relayer Settlement (4 XLM -> Vendor A)', ...txSpend });

    // Step D: Retry GET with X-Payment-Proof -> Vendor Server verifies Poseidon2 receipt live on Testnet -> HTTP 200 OK
    const paidRes = await fetch(endpointUrl, {
      headers: {
        'X-Payment-Proof': JSON.stringify({
          leaseId: lease1Id,
          invoiceNullifierHex,
          txHash: txSpend.hash,
          receiptCommitmentHex,
        }),
      },
    });
    const paidBody = await paidRes.json();
    if (paidRes.status !== 200 || !paidBody.verifiedOnChain) {
      throw new Error(`Expected HTTP 200 verified x402 response, got ${paidRes.status}: ${JSON.stringify(paidBody)}`);
    }
    console.log(`  [x402 Step 4] Retry GET with X-Payment-Proof -> HTTP 200 OK (on-chain Poseidon2 verify_receipt = true)`);

    // Verify wrong-amount tampering is rejected by on-chain verify_receipt
    const tamperCheck = await verifyReceiptOnChain({
      rpcUrl: RPC_URL,
      contractId,
      leaseId: lease1Id,
      recipient: vendorA.publicKey(),
      amountStroops: '39999999',
      invoiceNullifierHex,
    });
    if (tamperCheck.verified !== false) {
      throw new Error('Expected tampered amount verify_receipt to return false!');
    }

    x402Trace = {
      invoiceId,
      priceStroops: x402PriceStroops.toString(),
      priceXlm: '4.00',
      vendorLabel: vendors[0].label,
      vendorAddress: vendorA.publicKey(),
      relayerAddress: relayer.publicKey(),
      invoiceNullifierHex,
      spendDigestHex: digestBuf.toString('hex'),
      receiptCommitmentHex,
      txHash: txSpend.hash,
      ledger: txSpend.ledger,
      explorerUrl: txSpend.explorerUrl,
      step1Status: 402,
      step4Status: 200,
      verifiedOnChain: true,
      tamperedAmountRejected: true,
      responsePayload: paidBody.data,
    };
  } finally {
    await new Promise((resolve) => x402Server.close(resolve));
  }

  console.log('\n[7/7] Executing 1-TX Owner Kill-Switch on Lease #2 & verifying 5 live browser RPC probes...');
  const txRevoke2 = await submitAndConfirm(
    owner,
    contract.call('revoke_lease', nativeToScVal(BigInt(lease2Id), { type: 'u64' })),
    'revoke_lease_2',
  );
  txLog.push({ step: '8. Revoke Lease #2 (1-TX Kill-Switch)', ...txRevoke2 });

  // Build unsigned read-only query XDRs for live browser Soroban RPC reads
  const rpcQueries = {
    getVaultXdr: buildReadOnlyTxXdr(contractId, 'get_vault'),
    getLease1Xdr: buildReadOnlyTxXdr(contractId, 'get_lease', nativeToScVal(BigInt(lease1Id), { type: 'u64' })),
    getLease2Xdr: buildReadOnlyTxXdr(contractId, 'get_lease', nativeToScVal(BigInt(lease2Id), { type: 'u64' })),
    verifyReceiptValidXdr: buildReadOnlyTxXdr(
      contractId,
      'verify_receipt',
      nativeToScVal(BigInt(lease1Id), { type: 'u64' }),
      new Address(vendorA.publicKey()).toScVal(),
      nativeToScVal(x402PriceStroops, { type: 'i128' }),
      nativeToScVal(Buffer.from(invoiceNullifierHex, 'hex'), { type: 'bytes' }),
    ),
    verifyReceiptTamperedXdr: buildReadOnlyTxXdr(
      contractId,
      'verify_receipt',
      nativeToScVal(BigInt(lease1Id), { type: 'u64' }),
      new Address(vendorA.publicKey()).toScVal(),
      nativeToScVal(39_999_999n, { type: 'i128' }),
      nativeToScVal(Buffer.from(invoiceNullifierHex, 'hex'), { type: 'bytes' }),
    ),
  };

  // Build 5 live adversarial probes with patchable intent_deadline so judges can run them live anytime
  const dummySigHex = '00'.repeat(64);
  const freshNullifierHex = (tag) => crypto.createHash('sha256').update(`KL_PROBE_${tag}_${Date.now()}`).digest('hex');

  const probeDefs = [
    {
      id: 'exceeds_per_tx_cap',
      title: 'Over Per-TX Cap (6 XLM > 5 XLM)',
      description: 'Lease #1 attempts a 6.00 XLM transfer exceeding its 5.00 XLM per-transaction cap.',
      expectedErrorName: 'ExceedsPerTxCap',
      expectedErrorPattern: 'Error(Contract, #14)',
      params: {
        leaseId: lease1Id,
        recipient: vendorA.publicKey(),
        amountStroops: '60000000',
        vendorCapStroops: vendors[0].capStroops.toString(),
        invoiceNullifierHex: freshNullifierHex('OVER_CAP'),
        proofSiblings: proofA.siblings,
        proofPathBits: proofA.pathBits,
        agentSigHex: dummySigHex,
      },
    },
    {
      id: 'rogue_vendor_merkle',
      title: 'Unapproved Rogue Vendor (Poseidon2 Proof Fail)',
      description: 'Lease #1 attempts to pay 1.00 XLM to a rogue address outside the private BN254 Poseidon2 Merkle root.',
      expectedErrorName: 'InvalidMerkleProof',
      expectedErrorPattern: 'Error(Contract, #19)',
      params: {
        leaseId: lease1Id,
        recipient: rogueVendor.publicKey(),
        amountStroops: '10000000',
        vendorCapStroops: vendors[0].capStroops.toString(),
        invoiceNullifierHex: freshNullifierHex('ROGUE_VENDOR'),
        proofSiblings: proofA.siblings,
        proofPathBits: proofA.pathBits,
        agentSigHex: dummySigHex,
      },
    },
    {
      id: 'nullifier_replay',
      title: 'Invoice Nullifier Replay Attack',
      description: 'Relayer replays the already-settled x402 invoice nullifier on Lease #1.',
      expectedErrorName: 'NullifierAlreadyUsed',
      expectedErrorPattern: 'Error(Contract, #17)',
      params: {
        leaseId: lease1Id,
        recipient: vendorA.publicKey(),
        amountStroops: x402PriceStroops.toString(),
        vendorCapStroops: vendors[0].capStroops.toString(),
        invoiceNullifierHex,
        proofSiblings: proofA.siblings,
        proofPathBits: proofA.pathBits,
        agentSigHex: dummySigHex,
      },
    },
    {
      id: 'revoked_lease',
      title: 'Revoked Lease Kill-Switch Enforcement',
      description: 'Revoked Lease #2 attempts a 1.00 XLM spend after 1-TX owner revocation.',
      expectedErrorName: 'LeaseRevoked',
      expectedErrorPattern: 'Error(Contract, #10)',
      params: {
        leaseId: lease2Id,
        recipient: vendorA.publicKey(),
        amountStroops: '10000000',
        vendorCapStroops: vendors[0].capStroops.toString(),
        invoiceNullifierHex: freshNullifierHex('REVOKED'),
        proofSiblings: proofA.siblings,
        proofPathBits: proofA.pathBits,
        agentSigHex: dummySigHex,
      },
    },
    {
      id: 'forged_ed25519_sig',
      title: 'Forged Ed25519 Agent Signature Trap',
      description: 'Valid vendor, cap, Merkle proof, and fresh nullifier, but invalid 64-byte Ed25519 signature.',
      expectedErrorName: 'Ed25519HostTrap',
      expectedErrorPattern: 'Error(Crypto, InvalidInput)',
      params: {
        leaseId: lease1Id,
        recipient: vendorA.publicKey(),
        amountStroops: '10000000',
        vendorCapStroops: vendors[0].capStroops.toString(),
        invoiceNullifierHex: freshNullifierHex('FORGED_SIG'),
        proofSiblings: proofA.siblings,
        proofPathBits: proofA.pathBits,
        agentSigHex: 'ff'.repeat(64),
      },
    },
  ];

  const adversarialProbes = [];
  const probeDeadline = Math.floor(Date.now() / 1000) + 600;
  for (const def of probeDefs) {
    const built = buildPatchableSpendProbeXdr(contractId, def.params);
    const patchedXdr = patchDeadlineInXdr(built.txXdrBase64, built.deadlineByteOffset, probeDeadline);
    const simResult = await simulateRawXdr(patchedXdr);
    const errStr = String(simResult.error || '');
    const matched = errStr.toLowerCase().includes(def.expectedErrorPattern.toLowerCase());
    if (!matched) {
      throw new Error(
        `Probe ${def.id} failed verification! Expected "${def.expectedErrorPattern}", got: ${errStr}`,
      );
    }
    console.log(`  [Probe OK] ${def.id} -> ${def.expectedErrorName} (verified live on Testnet)`);
    adversarialProbes.push({
      id: def.id,
      title: def.title,
      description: def.description,
      expectedErrorName: def.expectedErrorName,
      expectedErrorPattern: def.expectedErrorPattern,
      verifiedLiveError: errStr.split('\n')[0].slice(0, 220),
      txXdrBase64: built.txXdrBase64,
      deadlineByteOffset: built.deadlineByteOffset,
    });
  }

  // Verify live final on-chain vault balance & lease states
  const liveVaultSim = await server.simulateTransaction(
    new TransactionBuilder(new Account(ZERO_ACCOUNT, '0'), {
      fee: '100',
      networkPassphrase: NETWORK_PASSPHRASE,
    })
      .addOperation(contract.call('get_vault'))
      .setTimeout(30)
      .build(),
  );
  const liveVault = scValToNative(liveVaultSim.result.retval);
  if (BigInt(liveVault.vault_balance) !== 96_0000000n || BigInt(liveVault.total_spent) !== 4_0000000n) {
    throw new Error(`Unexpected live vault state: ${JSON.stringify(liveVault, (_, v) => (typeof v === 'bigint' ? v.toString() : v))}`);
  }

  const deployment = {
    schemaVersion: '1.0.0',
    deployedAtIso: new Date().toISOString(),
    network: 'Stellar Testnet',
    networkPassphrase: NETWORK_PASSPHRASE,
    rpcUrl: RPC_URL,
    protocolVersion: Number(versionInfo.protocolVersion),
    captiveCoreVersion: versionInfo.captiveCoreVersion || null,
    contractId,
    contractExplorerUrl: expertContractUrl(contractId),
    wasmHashHex,
    wasmBytes: wasm.length,
    token: {
      symbol: 'XLM',
      name: 'Native XLM Stellar Asset Contract (SAC)',
      decimals: 7,
      contractId: nativeXlmSac,
      explorerUrl: expertContractUrl(nativeXlmSac),
    },
    actors: {
      owner: { address: owner.publicKey(), explorerUrl: expertAccountUrl(owner.publicKey()) },
      relayer: { address: relayer.publicKey(), explorerUrl: expertAccountUrl(relayer.publicKey()) },
      vendorA: {
        label: vendors[0].label,
        address: vendorA.publicKey(),
        capStroops: vendors[0].capStroops.toString(),
        capXlm: '5.00',
        explorerUrl: expertAccountUrl(vendorA.publicKey()),
      },
      vendorB: {
        label: vendors[1].label,
        address: vendorB.publicKey(),
        capStroops: vendors[1].capStroops.toString(),
        capXlm: '2.00',
        explorerUrl: expertAccountUrl(vendorB.publicKey()),
      },
      rogueVendor: {
        label: 'Unapproved Rogue Vendor',
        address: rogueVendor.publicKey(),
        explorerUrl: expertAccountUrl(rogueVendor.publicKey()),
      },
      agentLease1PubkeyHex: agentLease1.rawPublicKey().toString('hex'),
      agentLease2PubkeyHex: agentLease2.rawPublicKey().toString('hex'),
    },
    poseidon2Allowlist: {
      field: 'BN254 Fr (Protocol 30 native soroban-poseidon T=4)',
      treeDepth: tree.depth,
      vendorRootHex: u256ToHex(tree.root),
      leaves: [
        { label: vendors[0].label, capXlm: '5.00', leafHex: u256ToHex(proofA.leaf) },
        { label: vendors[1].label, capXlm: '2.00', leafHex: u256ToHex(proofB.leaf) },
      ],
      onChainParityVerified: true,
    },
    snapshotState: {
      vaultBalanceStroops: BigInt(liveVault.vault_balance).toString(),
      totalSpentStroops: BigInt(liveVault.total_spent).toString(),
      totalTxCount: Number(liveVault.total_tx_count),
      paused: Boolean(liveVault.paused),
      activeLeaseId: lease1Id,
      revokedLeaseId: lease2Id,
      lease1ExpiresAt: Number(leaseExpiresAt),
    },
    x402Trace,
    transactions: txLog.map((t) => ({
      step: t.step,
      label: t.label,
      hash: t.hash,
      ledger: t.ledger,
      explorerUrl: t.explorerUrl,
    })),
    rpcQueries,
    adversarialProbes,
  };

  const jsonStr = JSON.stringify(deployment, null, 2);
  // Hard secret-leak assertion: ensure no Stellar secret seed (S...) exists anywhere in output
  if (/\bS[A-Z2-7]{55}\b/.test(jsonStr)) {
    throw new Error('SECURITY ABORT: Detected Stellar secret key pattern in deployment.json!');
  }

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, jsonStr + '\n', 'utf8');

  console.log('\n=== DEPLOYMENT & LIVE E2E VERIFICATION COMPLETE ===');
  console.log(`Contract ID : ${contractId}`);
  console.log(`Vault Bal   : 96.00 XLM (100 deposited - 4 settled via x402)`);
  console.log(`Transactions: ${txLog.length} confirmed on Stellar Testnet Protocol ${versionInfo.protocolVersion}`);
  console.log(`Saved JSON  : ${OUT_PATH}`);
}

main().catch((err) => {
  console.error('\n[FATAL]', err);
  process.exit(1);
});
