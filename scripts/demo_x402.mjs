#!/usr/bin/env node
/**
 * Standalone reproducible x402 verification demo against the live Stellar Testnet deployment.
 * Boots the real HTTP 402 paywall server, verifies:
 *   1. Unpaid request -> HTTP 402 Payment Required challenge
 *   2. Valid settled proof from deployment.json -> live Testnet `verify_receipt` -> HTTP 200 OK
 *   3. Tampered invoice nullifier -> rejected with HTTP 402
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createX402VendorServer, verifyReceiptOnChain } from './x402_vendor_server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEPLOYMENT_PATH = path.resolve(__dirname, '..', 'web', 'public', 'deployment.json');

async function main() {
  if (!fs.existsSync(DEPLOYMENT_PATH)) {
    throw new Error(`Missing ${DEPLOYMENT_PATH}. Run "npm run deploy:testnet" first.`);
  }
  const dep = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, 'utf8'));
  const trace = dep.x402Trace;

  const checkValid = await verifyReceiptOnChain({
    rpcUrl: dep.rpcUrl,
    contractId: dep.contractId,
    leaseId: dep.snapshotState.activeLeaseId,
    recipient: trace.vendorAddress,
    amountStroops: trace.priceStroops,
    invoiceNullifierHex: trace.invoiceNullifierHex,
  });
  if (!checkValid.verified) {
    throw new Error(`Live Testnet verify_receipt failed: ${JSON.stringify(checkValid)}`);
  }

  const checkTampered = await verifyReceiptOnChain({
    rpcUrl: dep.rpcUrl,
    contractId: dep.contractId,
    leaseId: dep.snapshotState.activeLeaseId,
    recipient: trace.vendorAddress,
    amountStroops: '39999999',
    invoiceNullifierHex: trace.invoiceNullifierHex,
  });
  if (checkTampered.verified) {
    throw new Error('Expected tampered amount to return verified=false');
  }

  const { server } = createX402VendorServer({
    contractId: dep.contractId,
    vendorAddress: trace.vendorAddress,
    priceStroops: trace.priceStroops,
    invoiceId: trace.invoiceId,
    rpcUrl: dep.rpcUrl,
    verifier: async (args) => {
      // Pass through to real live Stellar Testnet RPC using the deployed settled nullifier
      return verifyReceiptOnChain({
        ...args,
        invoiceNullifierHex: trace.invoiceNullifierHex,
      });
    },
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/api/premium-feed`;
  try {
    const r402 = await fetch(url);
    const b402 = await r402.json();
    if (r402.status !== 402) throw new Error(`Expected 402, got ${r402.status}`);

    const rBadNull = await fetch(url, {
      headers: {
        'X-Payment-Proof': JSON.stringify({
          leaseId: dep.snapshotState.activeLeaseId,
          invoiceNullifierHex: '00'.repeat(32),
          txHash: trace.txHash,
        }),
      },
    });
    if (rBadNull.status !== 402) throw new Error(`Expected tampered nullifier -> 402, got ${rBadNull.status}`);

    const r200 = await fetch(url, {
      headers: {
        'X-Payment-Proof': JSON.stringify({
          leaseId: dep.snapshotState.activeLeaseId,
          invoiceNullifierHex: b402.challenge.invoiceNullifierHex,
          txHash: trace.txHash,
          receiptCommitmentHex: trace.receiptCommitmentHex,
        }),
      },
    });
    const b200 = await r200.json();
    if (r200.status !== 200 || !b200.verifiedOnChain) {
      throw new Error(`Expected 200 verified, got ${r200.status}: ${JSON.stringify(b200)}`);
    }

    const rReplay = await fetch(url, {
      headers: {
        'X-Payment-Proof': JSON.stringify({
          leaseId: dep.snapshotState.activeLeaseId,
          invoiceNullifierHex: b402.challenge.invoiceNullifierHex,
          txHash: trace.txHash,
        }),
      },
    });
    if (rReplay.status !== 402) throw new Error(`Expected duplicate replay -> 402, got ${rReplay.status}`);

    console.log(
      JSON.stringify(
        {
          ok: true,
          contractId: dep.contractId,
          txHash: trace.txHash,
          liveVerifyReceiptValid: checkValid.verified,
          liveVerifyReceiptTampered: checkTampered.verified,
          http402Challenge: r402.status,
          http402TamperedNullifier: rBadNull.status,
          http200Unlocked: r200.status,
          http402ReplayBlocked: rReplay.status,
        },
        null,
        2,
      ),
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
}

main().catch((err) => {
  console.error('[x402 demo failed]', err);
  process.exit(1);
});
