# KeyLease — Scoped AI-Agent Treasury & Private BN254 Poseidon2 Allowlists on Stellar Protocol 30

> **Live Stellar Testnet Verifier (Zero Wallet Needed):** https://lhortl.github.io/stellar-keylease/  
> **Live Testnet HD Walkthrough Video (MP4):** https://lhortl.github.io/stellar-keylease/keylease-demo.mp4  
> **Live Testnet Contract ID (Protocol 30):** [`CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX`](https://stellar.expert/explorer/testnet/contract/CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX)  
> **Built for:** Stellar Hacks: Full Orbit (Protocol 30 · Native BN254 Poseidon2 · x402 · MCP)

---

## Problem Statement

Autonomous AI agents paying APIs and services over `x402` (`HTTP 402 Payment Required`) face a painful binary today:

1. **Give the agent a raw Stellar private key** -> a single prompt injection or compromised runtime can drain the entire wallet or route funds to attacker-controlled addresses.
2. **Keep a human in the loop for every payment** -> autonomous machine-to-machine workflows stall completely.
3. **Publish plaintext vendor allowlists & credit limits on-chain** -> reveals confidential supplier relationships, negotiated spend caps, and agent operating budgets to every observer.

**KeyLease** solves all three natively on **Stellar Protocol 30**: treasury owners lock funds into a non-custodial Stellar Asset Contract (SAC) vault and issue scoped, revocable **Ed25519 session leases** guarded by **per-TX caps, rolling epoch budgets, bounded intent expiry, persistent anti-replay nullifiers, and a private BN254 Poseidon2 Merkle vendor allowlist root**. Permissionless relayers settle `x402` payments on behalf of gasless agents, and vendors verify cryptographic **selective-disclosure Poseidon2 receipt commitments** directly on-chain.

---

## Architecture

```mermaid
flowchart LR
  Owner["Treasury Owner (Cold Key)"] -->|"1. deposit XLM SAC & grant_lease(vendor_root)"| Vault["KeyLease Soroban Contract (Protocol 30)"]
  Agent["AI Agent (MCP + Ephemeral Ed25519)"] -->|"2. GET /api/premium-feed"| Paywall["x402 Vendor Paywall"]
  Paywall -->|"3. HTTP 402 + invoiceNullifier"| Agent
  Agent -->|"4. BN254 Poseidon2 Proof + 193B Ed25519 Intent"| Relayer["Gasless Relayer"]
  Relayer -->|"5. spend_with_lease()"| Vault
  Vault -->|"6. Verify Caps + Poseidon2 Root + Ed25519 -> Transfer SAC + Store Receipt"| Paywall
  Paywall -->|"7. verify_receipt() -> true -> HTTP 200 OK"| Agent
```

### Why Dedicated Policy Vault vs. Custom Account (`__check_auth`)?

| Dimension | KeyLease Policy Vault (Chosen) | Custom Account (`__check_auth`) |
| --- | --- | --- |
| **Gasless Agent Settlement** | Permissionless relayer pays XLM fees; agents never hold XLM or own accounts | Requires custom fee-bump / auth-entry relayer wrapping |
| **Private Vendor Allowlists** | Verifies Protocol 30 native BN254 Poseidon2 Merkle proofs inline (`soroban-poseidon`) | Variable-length Merkle witnesses complicate standard wallet signing |
| **Selective-Disclosure Receipts** | Atomically persists BN254 Poseidon2 receipt commitment + persistent anti-replay nullifier | Needs a separate external receipt registry for `x402` paywalls |
| **Blast-Radius Kill-Switches** | 1-TX `revoke_lease(id)` per agent or global `set_paused(true)` circuit breaker | Modifying account signers impacts primary treasury threshold state |

---

## Stellar Protocol 30 Capabilities Used

- **Native BN254 Poseidon2 (`soroban-poseidon = "30.0.0"`, `T=4`, `Bn254Fr`)**:
  - **Private Vendor Allowlist Leaves**: `H_poseidon2([1, addr_hi, addr_lo, vendor_cap])` — only the 32-byte `vendor_root` and pinned `tree_depth` (`0..=16`) are stored on-chain; individual vendor addresses and per-vendor caps stay private off-chain until presented.
  - **Single-Permutation Merkle Internal Nodes**: `H_poseidon2([2, left, right])` (3 inputs = `rate`, 1 permutation per depth level), reusing a single `Poseidon2Sponge<4, Bn254Fr>` instance across Merkle verification and receipt hashing to minimize CPU/memory budget.
  - **Selective-Disclosure Receipt Commitments**: `H_poseidon2([3, lease_id, addr_hi, addr_lo, amount, nullifier_hi, nullifier_lo])`. On-chain `ReceiptRecord` stores `{ commitment, timestamp, epoch_index }` without leaking redundant plaintext vendor ceilings.
- **Canonical Field & Digest Security**:
  - Strict `< r_BN254` field validation (`NonCanonicalFieldElement`), fixed-length **193-byte** SHA-256 domain-separated spend intent digest (`KEYLEASE_SPEND_V1 || network_id || sha256(contract_xdr) || lease_id || sha256(recipient_xdr) || amount || vendor_cap || invoice_nullifier || intent_deadline`), bounded `intent_deadline <= now + 86_400`, `created_at`-anchored rolling epochs, and persistent storage TTL hygiene (`extend_ttl` + permissionless `bump_ttl`).

---

## Live Stellar Testnet Proof (Protocol 30)

Every contract call and `x402` settlement below is permanently verifiable on Stellar Testnet:

- **Contract ID**: [`CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX`](https://stellar.expert/explorer/testnet/contract/CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX)
- **Optimized WASM**: `artifacts/keylease.wasm` (`35,475 bytes`, SHA-256 `c6e79dd3dace6aea03cc203636978e438da7acc8ec10b472ee3c23576ac17fc9`)
- **Native XLM SAC**: [`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC)
- **BN254 Poseidon2 `vendor_root`**: `0x0015bfe690cc9007edabc870c8bc786ad34aecb026070cd619eaaaeb8f0f0f4a` (verified bit-exact against live Testnet host!)
- **Live Vault State**: `100.00 XLM` deposited -> `4.00 XLM` settled via relayer `x402` -> **`96.00 XLM`** remaining; Lease `#1 (x402bot)` `ACTIVE`, Lease `#2 (killdemo)` `REVOKED`.

| Step | Ledger | Transaction Hash | Stellar Expert |
| --- | ---: | --- | --- |
| 1. Upload Optimized WASM | `#6,364,067` | `44fd8897207f...926385a8` | [View TX](https://stellar.expert/explorer/testnet/tx/44fd8897207fd82d5c414f1f5effb88d7c2cde9d2c2f4c31e2fdde84926385a8) |
| 2. Deploy KeyLease Contract | `#6,364,068` | `07d4eefac23a...7b7bdd06` | [View TX](https://stellar.expert/explorer/testnet/tx/07d4eefac23a3028a324143a5690ce15e3c0c8cfcc62b8151f85bd1c7b7bdd06) |
| 3. Initialize Vault (Native XLM SAC) | `#6,364,069` | `46c174661b0d...6eb966a3` | [View TX](https://stellar.expert/explorer/testnet/tx/46c174661b0dff8401e1c042cf1b0fc408323117fe0ac17ff0c675646eb966a3) |
| 4. Deposit 100 XLM into Vault | `#6,364,070` | `681bfaac1e96...918bb893` | [View TX](https://stellar.expert/explorer/testnet/tx/681bfaac1e963eb7e553c2fc69bcae363d858551ce07bac60a023c7a918bb893) |
| 5. Grant Lease #1 (`x402bot`, Active) | `#6,364,071` | `43c9da381480...9f9b60ada` | [View TX](https://stellar.expert/explorer/testnet/tx/43c9da381480b10f4a401e90b891e5212411d85eb212e2715c4a2ed9f9b60ada) |
| 6. Grant Lease #2 (`killdemo`) | `#6,364,072` | `02c1bef16d45...acbdbd78` | [View TX](https://stellar.expert/explorer/testnet/tx/02c1bef16d455625ccdc710c9d9af98529c072ccc312fde5ac470a97acbdbd78) |
| 7. **x402 Relayer Settlement (4.00 XLM)** | `#6,364,073` | `8b0b973740b3...42a65fd` | [View TX](https://stellar.expert/explorer/testnet/tx/8b0b973740b344b6de862aca6a42727fad1e3a78ec8ff7baf2d71a5eb42a65fd) |
| 8. Revoke Lease #2 (1-TX Kill-Switch) | `#6,364,074` | `5bea8dafe87f...36a6d51fd` | [View TX](https://stellar.expert/explorer/testnet/tx/5bea8dafe87f6c85af814e3404178deb2dd50065e7536c15b184a6736a6d51fd) |

---

## Repository Structure

```text
stellar-keylease/
├── contracts/keylease/src/lib.rs       # Soroban Protocol 30 Rust contract (16 fns, 9 tests)
├── artifacts/keylease.wasm             # Optimized WASM (35,475 B via stellar-cli 30.1.0)
├── shared/
│   ├── poseidon2_params_bn254_t4.json  # Exact soroban-poseidon 30.0.0 BN254 T=4 constants
│   ├── poseidon2_bn254.mjs             # Bit-exact JS BN254 Poseidon2, Merkle tree & Ed25519 digest
│   └── poseidon2_bn254.test.mjs        # Rust golden-vector parity & tamper tests
├── mcp/keylease-mcp.mjs                # 6-tool stdio JSON-RPC 2.0 MCP Server for AI agents
├── scripts/
│   ├── x402_vendor_server.mjs          # Zero-dep HTTP 402 paywall verifying live Testnet receipts
│   ├── deploy_and_demo.mjs             # Reproducible Testnet deploy + 8 TXs + 5 live probes
│   ├── demo_x402.mjs                   # Reproducible HTTP 402 -> Testnet verify_receipt -> 200 OK
│   ├── build_web.mjs                   # Static GitHub Pages bundler
│   └── verify_web_e2e.mjs              # Live RPC XDR decode + adversarial probe + UI compliance suite
└── web/                                # Zero-wallet live Testnet Web Console (GitHub Pages)
```

---

## How to Run & Verify (Single-Command Demo)

### Zero-Setup Judge Verification (Recommended)
Open the live Testnet console at **https://lhortl.github.io/stellar-keylease/** (no wallet extension required):
1. Inspect live on-chain vault balance (`96.00 XLM`) and Lease `#1 (ACTIVE)` / `#2 (REVOKED)` fetched directly from `https://soroban-testnet.stellar.org`.
2. Open **Live Adversarial Guardrails** -> click **Run All 5 Live Testnet Probes** to execute live Soroban `simulateTransaction` attacks (`ExceedsPerTxCap #14`, `InvalidMerkleProof #19`, `NullifierAlreadyUsed #17`, `LeaseRevoked #10`, and `Ed25519HostTrap`).
3. Open **x402 & Receipt Verifier** -> click **Verify Genuine Receipt (4.00 XLM)** (`true`) and **Probe Tampered Amount (3.9999999 XLM)** (`false`).

### Local Prerequisites
- **Node.js 20+** (runs all JS crypto parity, MCP, live `x402`, and live Testnet RPC tests; zero secrets required)
- **Rust 1.92+ & Stellar CLI 30+** (only needed if recompiling the Soroban WASM contract)
- Optional environment variables (no secrets): `STELLAR_RPC_URL` (default `https://soroban-testnet.stellar.org`), `KEYLEASE_CONTRACT_ID` (default `CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX`).

### 1. Run Full Verification Suite in One Command
```bash
npm install && npm run web:build && npm run test:all
```
This runs:
- `npm run test:crypto` — Bit-exact BN254 Poseidon2 parity with `soroban-poseidon 30.0.0` Rust golden vectors (`4/4`)
- `npm run test:mcp` — Self-test of all 6 MCP JSON-RPC agent tools (`6/6`)
- `npm run demo:x402` — Local HTTP 402 vendor paywall (`127.0.0.1`) verifying the live settled Stellar Testnet receipt (`402 -> tampered 402 -> 200 OK -> replay 402`)
- `npm run test:web` — Live Stellar Testnet XDR decoding + all 5 live adversarial guardrail probes + UI/a11y/secret scan

### 2. Run Rust Soroban Unit & Adversarial Contract Tests (9/9)
```bash
cargo test
stellar contract build --package keylease --out-dir artifacts
```

### 3. Deploy Your Own Fresh Instance on Stellar Testnet
```bash
npm run deploy:testnet
```
*(Generates fresh disposable Testnet keypairs via Friendbot, deploys `artifacts/keylease.wasm`, executes the full 8-TX lifecycle including live `x402` settlement, and never persists any secret key to disk.)*

### 4. Connect the MCP Server to Claude Desktop / Cursor / Any MCP Client
```json
{
  "mcpServers": {
    "stellar-keylease": {
      "command": "node",
      "args": ["./mcp/keylease-mcp.mjs"],
      "env": {
        "KEYLEASE_CONTRACT_ID": "CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX",
        "STELLAR_RPC_URL": "https://soroban-testnet.stellar.org"
      }
    }
  }
}
```

### Honest Scope & Current Limitations
- **Live on Stellar Testnet Protocol 30**: The Soroban contract (`CDH2QJUVBZVJY3FLW2R2ONH2SUA4ZMZEXYQ6TSVCXDMEILWS5IHY7ULX`), all 8 lifecycle transactions (including the `4.00 XLM` relayer-settled `x402` payment), BN254 Poseidon2 Merkle allowlist verification, `verify_receipt`, and all 5 live browser guardrail simulations run directly against `soroban-testnet.stellar.org`.
- **Runs locally / off-chain**: The `x402` HTTP 402 paywall server (`scripts/x402_vendor_server.mjs`) and stdio MCP server (`mcp/keylease-mcp.mjs`) run locally in Node.js while calling live Stellar Testnet RPC; the browser verifier intentionally requires no Freighter/wallet key so any judge can test read/verify/adversarial probes in one click without Testnet XLM.
- **Testnet only**: KeyLease is deployed on Stellar Testnet with disposable Friendbot accounts and has not undergone a third-party mainnet security audit yet.

---

## License

MIT — see [LICENSE](./LICENSE).
