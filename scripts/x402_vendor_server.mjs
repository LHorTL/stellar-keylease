#!/usr/bin/env node
/**
 * KeyLease x402 (HTTP 402 Payment Required) Vendor Paywall Server
 *
 * Implements the full x402 -> Stellar Testnet KeyLease settlement -> on-chain Poseidon2
 * `verify_receipt` verification loop with zero external server dependencies.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import {
  Address,
  Contract,
  Networks,
  TransactionBuilder,
  Account,
  nativeToScVal,
  scValToNative,
  rpc as SorobanRpc,
} from '@stellar/stellar-sdk';

export const TESTNET_RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
export const TESTNET_PASSPHRASE = Networks.TESTNET;
const ZERO_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

export function computeInvoiceNullifier(invoiceId, saltHex) {
  const h = crypto.createHash('sha256');
  h.update('KL_X402_NULLIFIER_V1:');
  h.update(String(invoiceId));
  h.update(':');
  h.update(Buffer.from(saltHex, 'hex'));
  return h.digest();
}

export async function verifyReceiptOnChain({
  rpcUrl = TESTNET_RPC_URL,
  contractId,
  leaseId,
  recipient,
  amountStroops,
  invoiceNullifierHex,
}) {
  const server = new SorobanRpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith('http://') });
  const contract = new Contract(contractId);
  const dummyAccount = new Account(ZERO_ACCOUNT, '0');
  const tx = new TransactionBuilder(dummyAccount, {
    fee: '100',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      contract.call(
        'verify_receipt',
        nativeToScVal(BigInt(leaseId), { type: 'u64' }),
        new Address(recipient).toScVal(),
        nativeToScVal(BigInt(amountStroops), { type: 'i128' }),
        nativeToScVal(Buffer.from(String(invoiceNullifierHex).replace(/^0x/i, ''), 'hex'), { type: 'bytes' }),
      ),
    )
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    return { verified: false, error: sim.error };
  }
  const ok = Boolean(scValToNative(sim.result.retval));
  return { verified: ok, cost: sim.cost || null };
}

export function createX402VendorServer({
  contractId,
  vendorAddress,
  priceStroops = '40000000',
  invoiceId = 'INV-2026-X402-001',
  invoiceSaltHex = 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
  challengeTtlSecs = 900,
  rpcUrl = TESTNET_RPC_URL,
  verifier = verifyReceiptOnChain,
}) {
  const invoiceNullifierHex = computeInvoiceNullifier(invoiceId, invoiceSaltHex).toString('hex');
  const challengeExpiresAt = Math.floor(Date.now() / 1000) + challengeTtlSecs;
  const redeemedNullifiers = new Set();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, protocol: 'x402-stellar-keylease/v1', vendorAddress }));
      return;
    }

    if (url.pathname !== '/api/premium-feed') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
      return;
    }

    const proofHeader = req.headers['x-payment-proof'];
    if (!proofHeader) {
      const challenge = {
        protocol: 'x402-stellar-keylease/v1',
        network: TESTNET_PASSPHRASE,
        rpcUrl,
        contractId,
        vendorAddress,
        amountStroops: String(priceStroops),
        asset: 'XLM (Native SAC)',
        invoiceId,
        invoiceNullifierHex,
        expiresAt: challengeExpiresAt,
      };
      res.writeHead(402, {
        'Content-Type': 'application/json',
        'X-Payment-Required': JSON.stringify(challenge),
      });
      res.end(JSON.stringify({ status: 402, message: 'Payment Required via Stellar KeyLease', challenge }));
      return;
    }

    try {
      const proof = JSON.parse(String(proofHeader));
      const cleanNullifier = String(proof?.invoiceNullifierHex || '').trim().replace(/^0x/i, '').toLowerCase();
      if (Math.floor(Date.now() / 1000) > challengeExpiresAt) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 402, error: 'challenge_expired' }));
        return;
      }
      if (
        !proof ||
        typeof proof.leaseId !== 'number' ||
        cleanNullifier !== invoiceNullifierHex
      ) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 402, error: 'invalid_or_mismatched_invoice_proof' }));
        return;
      }
      if (redeemedNullifiers.has(cleanNullifier)) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 402, error: 'invoice_already_redeemed' }));
        return;
      }

      const check = await verifier({
        rpcUrl,
        contractId,
        leaseId: proof.leaseId,
        recipient: vendorAddress,
        amountStroops: String(priceStroops),
        invoiceNullifierHex,
      });

      if (!check.verified) {
        res.writeHead(402, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 402, error: 'onchain_poseidon2_receipt_unverified', detail: check.error || null }));
        return;
      }
      redeemedNullifiers.add(cleanNullifier);

      res.writeHead(200, {
        'Content-Type': 'application/json',
        'X-Payment-Verified': 'true',
      });
      res.end(
        JSON.stringify({
          status: 200,
          verifiedOnChain: true,
          invoiceId,
          txHash: proof.txHash || null,
          receiptCommitmentHex: proof.receiptCommitmentHex || null,
          data: {
            feed: 'stellar-protocol30-telemetry',
            protocolVersion: 30,
            settledAsset: 'XLM',
            settledStroops: String(priceStroops),
            message: 'Access granted after cryptographic BN254 Poseidon2 receipt verification on Stellar Testnet.',
          },
        }),
      );
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'malformed_payment_proof', detail: String(err?.message || err) }));
    }
  });

  return { server, invoiceNullifierHex };
}
