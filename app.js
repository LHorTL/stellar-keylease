/**
 * KeyLease Live Stellar Testnet (Protocol 30) Inspector & Adversarial Guardrail Console.
 * Zero bundler bloat, zero private keys, 100% live JSON-RPC against soroban-testnet.stellar.org.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function crc16Xmodem(bytes) {
  let crc = 0x0000;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function encodeBase32(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function encodeStrKey(versionByte, raw32) {
  const payload = new Uint8Array(35);
  payload[0] = versionByte;
  payload.set(raw32, 1);
  const crc = crc16Xmodem(payload.subarray(0, 33));
  payload[33] = crc & 0xff;
  payload[34] = (crc >>> 8) & 0xff;
  return encodeBase32(payload);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

/** Minimal deterministic Soroban ScVal XDR decoder (Protocol 30) */
class XdrReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.offset = 0;
  }

  u32() {
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return v;
  }

  i32() {
    const v = this.view.getInt32(this.offset, false);
    this.offset += 4;
    return v;
  }

  u64() {
    const v = this.view.getBigUint64(this.offset, false);
    this.offset += 8;
    return v;
  }

  i64() {
    const v = this.view.getBigInt64(this.offset, false);
    this.offset += 8;
    return v;
  }

  raw(len) {
    const slice = this.bytes.subarray(this.offset, this.offset + len);
    this.offset += len;
    const pad = (4 - (len % 4)) % 4;
    this.offset += pad;
    return slice;
  }

  readScVal() {
    const type = this.u32();
    switch (type) {
      case 0: // scvBool
        return this.u32() !== 0;
      case 1: // scvVoid
        return null;
      case 3: // scvU32
        return this.u32();
      case 4: // scvI32
        return this.i32();
      case 5: // scvU64
        return this.u64();
      case 6: // scvI64
        return this.i64();
      case 9: { // scvU128
        const hi = this.u64();
        const lo = this.u64();
        return (hi << 64n) | lo;
      }
      case 10: { // scvI128
        const hi = this.i64();
        const lo = this.u64();
        return (hi << 64n) | lo;
      }
      case 11: { // scvU256
        const a = this.u64();
        const b = this.u64();
        const c = this.u64();
        const d = this.u64();
        const v = (a << 192n) | (b << 128n) | (c << 64n) | d;
        return '0x' + v.toString(16).padStart(64, '0');
      }
      case 13: { // scvBytes
        const len = this.u32();
        return bytesToHex(this.raw(len));
      }
      case 14: // scvString
      case 15: { // scvSymbol
        const len = this.u32();
        return new TextDecoder().decode(this.raw(len));
      }
      case 16: { // scvVec
        const present = this.u32();
        if (!present) return [];
        const len = this.u32();
        const arr = [];
        for (let i = 0; i < len; i++) arr.push(this.readScVal());
        return arr;
      }
      case 17: { // scvMap
        const present = this.u32();
        if (!present) return {};
        const len = this.u32();
        const obj = {};
        for (let i = 0; i < len; i++) {
          const k = this.readScVal();
          const v = this.readScVal();
          obj[String(k)] = v;
        }
        return obj;
      }
      case 18: { // scvAddress
        const addrType = this.u32();
        if (addrType === 0) {
          this.u32(); // PUBLIC_KEY_TYPE_ED25519 = 0
          return encodeStrKey(6 << 3, this.raw(32)); // G...
        }
        if (addrType === 1) {
          return encodeStrKey(2 << 3, this.raw(32)); // C...
        }
        throw new Error(`Unsupported ScAddressType ${addrType}`);
      }
      default:
        throw new Error(`Unsupported ScValType ${type}`);
    }
  }
}

function decodeScValB64(b64) {
  return new XdrReader(b64ToBytes(b64)).readScVal();
}

function patchDeadlineInXdr(txXdrBase64, deadlineByteOffset, newDeadlineSec) {
  const bytes = b64ToBytes(txXdrBase64);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  view.setBigUint64(deadlineByteOffset, BigInt(newDeadlineSec), false);
  return bytesToB64(bytes);
}

function formatXlm(stroops) {
  const n = BigInt(stroops);
  const sign = n < 0n ? '-' : '';
  const abs = n < 0n ? -n : n;
  const whole = abs / 10_000_000n;
  const frac = abs % 10_000_000n;
  const fullFrac = frac.toString().padStart(7, '0');
  const fracStr = abs > 0n && abs < 100_000n ? fullFrac.replace(/0+$/, '') : fullFrac.slice(0, 2);
  return `${sign}${whole.toLocaleString('en-US')}.${fracStr} XLM`;
}

function shortHash(str, head = 10, tail = 8) {
  if (!str || str.length <= head + tail + 3) return str || '--';
  return `${str.slice(0, head)}...${str.slice(-tail)}`;
}

function formatUtc(tsSec) {
  const d = new Date(Number(tsSec) * 1000);
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else node.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (typeof c === 'string') node.appendChild(document.createTextNode(c));
    else if (c) node.appendChild(c);
  }
  return node;
}

async function rpcCall(rpcUrl, method, params) {
  const t0 = performance.now();
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const ms = Math.round(performance.now() - t0);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(data.error.message || JSON.stringify(data.error));
  return { result: data.result, ms };
}

async function simulateDecode(rpcUrl, txXdrBase64) {
  const { result, ms } = await rpcCall(rpcUrl, 'simulateTransaction', {
    transaction: txXdrBase64,
  });
  if (result.error) {
    return { ok: false, error: result.error, ms };
  }
  const retvalB64 = result.results?.[0]?.xdr;
  return {
    ok: true,
    value: retvalB64 ? decodeScValB64(retvalB64) : null,
    ms,
  };
}

/* Accessible Tabs Controller (per modern-web-guidance `tabs` guide) */
function initTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function selectTab(targetTab, { moveFocus = false } = {}) {
    const panelId = targetTab.dataset.panel;
    for (const tab of tabs) {
      const active = tab === targetTab;
      tab.setAttribute('aria-selected', String(active));
      tab.toggleAttribute('focusgroupstart', active);
      tab.tabIndex = active ? 0 : -1;
    }
    for (const panel of panels) {
      const active = panel.id === panelId;
      if (active) {
        panel.removeAttribute('hidden');
      } else {
        panel.hidden = 'until-found';
      }
    }
    targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
    if (moveFocus) targetTab.focus();
  }

  for (const tab of tabs) {
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', (ev) => {
      const idx = tabs.indexOf(tab);
      let nextIdx = -1;
      if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        selectTab(tabs[nextIdx], { moveFocus: true });
      }
    });
  }

  // Sync tab state if browser find-in-page reveals a hidden="until-found" panel
  for (const panel of panels) {
    panel.addEventListener('beforematch', () => {
      const ownerTab = tabs.find((t) => t.dataset.panel === panel.id);
      if (ownerTab) selectTab(ownerTab);
    });
  }

  selectTab(tabs[0]);
}

let DEPLOYMENT = null;

function renderStaticDeployment(dep) {
  document.getElementById('link-expert-contract').href = dep.contractExplorerUrl;
  document.getElementById('link-x402-tx').href = dep.x402Trace.explorerUrl;
  document.getElementById('footer-deployed').textContent = `Deployed: ${dep.deployedAtIso.replace('T', ' ').slice(0, 19)} UTC`;

  document.getElementById('kv-contract').replaceChildren(
    el('a', { class: 'table-link', href: dep.contractExplorerUrl, target: '_blank', rel: 'noopener noreferrer', text: dep.contractId }),
  );
  document.getElementById('kv-wasm').replaceChildren(
    el('span', { class: 'break-all', text: dep.wasmHashHex }),
    document.createTextNode(' '),
    el('span', { class: 'muted', style: 'white-space: nowrap;', text: `(${dep.wasmBytes.toLocaleString('en-US')} bytes)` }),
  );
  document.getElementById('kv-sac').replaceChildren(
    el('a', { class: 'table-link', href: dep.token.explorerUrl, target: '_blank', rel: 'noopener noreferrer', text: dep.token.contractId }),
  );
  document.getElementById('kv-root').textContent = dep.poseidon2Allowlist.vendorRootHex;
  document.getElementById('kv-owner').replaceChildren(
    el('a', { class: 'table-link', href: dep.actors.owner.explorerUrl, target: '_blank', rel: 'noopener noreferrer', text: dep.actors.owner.address }),
  );
  document.getElementById('kv-relayer').replaceChildren(
    el('a', { class: 'table-link', href: dep.actors.relayer.explorerUrl, target: '_blank', rel: 'noopener noreferrer', text: dep.actors.relayer.address }),
  );

  document.getElementById('m-merkle').textContent = `Depth ${dep.poseidon2Allowlist.treeDepth}`;
  document.getElementById('m-merkle-sub').textContent = `${dep.poseidon2Allowlist.leaves.length} private vendors hashed`;

  // Vendors table
  const tbodyVendors = document.getElementById('tbody-vendors');
  tbodyVendors.replaceChildren();
  const vendorRows = [
    { ...dep.actors.vendorA, leafHex: dep.poseidon2Allowlist.leaves[0].leafHex },
    { ...dep.actors.vendorB, leafHex: dep.poseidon2Allowlist.leaves[1].leafHex },
  ];
  for (const v of vendorRows) {
    tbodyVendors.appendChild(
      el('tr', {}, [
        el('th', { scope: 'row', text: v.label }),
        el('td', { class: 'mono' }, [
          el('a', { class: 'table-link', href: v.explorerUrl, target: '_blank', rel: 'noopener noreferrer', text: shortHash(v.address, 12, 10) }),
        ]),
        el('td', { class: 'mono', text: `${v.capXlm} XLM` }),
        el('td', { class: 'mono', text: shortHash(v.leafHex, 18, 12) }),
      ]),
    );
  }

  // Adversarial probes table
  const tbodyProbes = document.getElementById('tbody-probes');
  tbodyProbes.replaceChildren();
  for (const probe of dep.adversarialProbes) {
    const resultCell = el('td', { id: `probe-status-${probe.id}` }, [
      el('span', { class: 'badge badge-neutral', text: 'Ready to simulate' }),
    ]);
    const hostCell = el('td', { id: `probe-host-${probe.id}`, class: 'mono host-err', text: probe.verifiedLiveError });
    const runBtn = el('button', { type: 'button', class: 'btn btn-secondary btn-small', text: 'Run Live Probe' });
    runBtn.addEventListener('click', () => runSingleProbe(probe, runBtn));

    tbodyProbes.appendChild(
      el('tr', {}, [
        el('th', { scope: 'row' }, [
          el('div', { text: probe.title }),
          el('div', { class: 'muted', text: probe.description }),
        ]),
        el('td', {}, [el('span', { class: 'badge badge-accent mono', text: probe.expectedErrorName })]),
        resultCell,
        hostCell,
        el('td', {}, [runBtn]),
      ]),
    );
  }

  // x402 flow trace
  const x402 = dep.x402Trace;
  const flowList = document.getElementById('x402-flow-list');
  flowList.replaceChildren();
  const steps = [
    {
      num: '1',
      title: 'HTTP 402 Payment Required Challenge',
      meta: `Agent requested GET /api/premium-feed -> vendor returned HTTP ${x402.step1Status} with invoice ${x402.invoiceId}, amount ${x402.priceXlm} XLM, and nullifier 0x${shortHash(x402.invoiceNullifierHex, 12, 10)}.`,
      badge: 'HTTP 402',
      cls: 'badge-warn',
    },
    {
      num: '2',
      title: 'MCP Budget Check + BN254 Poseidon2 Proof + Ed25519 Intent Sign',
      meta: `Agent verified remaining epoch budget locally, generated BN254 Poseidon2 Merkle proof for ${x402.vendorLabel}, and signed 193-byte domain-separated digest 0x${shortHash(x402.spendDigestHex, 12, 10)}.`,
      badge: 'Off-Chain Sign',
      cls: 'badge-accent',
    },
    {
      num: '3',
      title: 'Permissionless Relayer Settlement on Stellar Testnet',
      meta: `Relayer (${shortHash(x402.relayerAddress, 10, 8)}) submitted spend_with_lease on ledger #${x402.ledger}. Contract transferred ${x402.priceXlm} XLM to Vendor A and persisted Poseidon2 receipt commitment ${shortHash(x402.receiptCommitmentHex, 14, 10)}.`,
      badge: 'Settled On-Chain',
      cls: 'badge-ok',
    },
    {
      num: '4',
      title: 'On-Chain Selective-Disclosure Verification -> HTTP 200 OK',
      meta: `Vendor paywall invoked live Testnet verify_receipt(...) -> returned true (tampered 3.9999999 XLM check -> false) and unlocked the telemetry feed with HTTP ${x402.step4Status}.`,
      badge: 'HTTP 200 OK',
      cls: 'badge-ok',
    },
  ];
  for (const s of steps) {
    flowList.appendChild(
      el('li', { class: 'flow-step' }, [
        el('span', { class: 'step-num mono', text: s.num }),
        el('div', {}, [
          el('p', { class: 'step-title', text: s.title }),
          el('p', { class: 'step-meta mono', text: s.meta }),
        ]),
        el('span', { class: `badge ${s.cls}`, text: s.badge }),
      ]),
    );
  }

  // Confirmed TX table
  const tbodyTxs = document.getElementById('tbody-txs');
  tbodyTxs.replaceChildren();
  for (const tx of dep.transactions) {
    tbodyTxs.appendChild(
      el('tr', {}, [
        el('th', { scope: 'row', text: tx.step }),
        el('td', { class: 'mono', text: `#${tx.ledger.toLocaleString('en-US')}` }),
        el('td', { class: 'mono', text: shortHash(tx.hash, 18, 14) }),
        el('td', {}, [
          el('a', { class: 'table-link', href: tx.explorerUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Stellar Expert' }),
        ]),
      ]),
    );
  }
}

function effectiveEpochSpent(lease, nowSec) {
  const created = Number(lease.created_at || 0n);
  const epochSecs = Number(lease.epoch_secs || 0n);
  if (created > 0 && epochSecs > 0) {
    const curEpoch = Math.floor(Math.max(0, nowSec - created) / epochSecs);
    if (curEpoch > Number(lease.epoch_index || 0n)) {
      return 0n;
    }
  }
  return BigInt(lease.epoch_spent || 0n);
}

function renderLeasesTable(leases) {
  const tbody = document.getElementById('tbody-leases');
  tbody.replaceChildren();
  const nowSec = Math.floor(Date.now() / 1000);
  for (const lease of leases) {
    const expired = !lease.revoked && nowSec >= Number(lease.expires_at);
    const stateBadge = lease.revoked
      ? el('span', { class: 'badge badge-err', text: 'REVOKED' })
      : expired
        ? el('span', { class: 'badge badge-warn', text: 'EXPIRED' })
        : el('span', { class: 'badge badge-ok', text: 'ACTIVE' });
    const curEpochSpent = effectiveEpochSpent(lease, nowSec);
    tbody.appendChild(
      el('tr', {}, [
        el('th', { scope: 'row', class: 'mono', text: `#${lease.id} (${lease.label})` }),
        el('td', {}, [stateBadge]),
        el('td', { class: 'mono', text: formatXlm(lease.per_tx_cap) }),
        el('td', { class: 'mono', text: `${formatXlm(curEpochSpent)} / ${formatXlm(lease.epoch_cap)}` }),
        el('td', { class: 'mono', text: `${formatXlm(lease.total_spent)} (${lease.tx_count} TX)` }),
        el('td', { class: 'mono', text: `Depth ${lease.tree_depth}` }),
        el('td', { class: 'mono', text: formatUtc(lease.expires_at) }),
      ]),
    );
  }
}

async function refreshLiveRpc() {
  const dep = DEPLOYMENT;
  if (!dep) return;
  const badge = document.getElementById('rpc-status-badge');
  const notice = document.getElementById('rpc-notice');
  const btn = document.getElementById('btn-refresh-rpc');
  btn.disabled = true;
  badge.className = 'badge badge-neutral';
  badge.textContent = 'Querying Testnet RPC...';

  try {
    const [ledgerRes, vaultRes, l1Res, l2Res] = await Promise.all([
      rpcCall(dep.rpcUrl, 'getLatestLedger', {}),
      simulateDecode(dep.rpcUrl, dep.rpcQueries.getVaultXdr),
      simulateDecode(dep.rpcUrl, dep.rpcQueries.getLease1Xdr),
      simulateDecode(dep.rpcUrl, dep.rpcQueries.getLease2Xdr),
    ]);

    if (!vaultRes.ok || !l1Res.ok || !l2Res.ok) {
      throw new Error(vaultRes.error || l1Res.error || l2Res.error || 'Simulation failed');
    }

    const vault = vaultRes.value;
    const leases = [l1Res.value, l2Res.value];
    const activeCount = leases.filter((l) => !l.revoked).length;
    const revokedCount = leases.filter((l) => l.revoked).length;

    document.getElementById('m-balance').textContent = formatXlm(vault.vault_balance);
    document.getElementById('m-spent').textContent = formatXlm(vault.total_spent);
    document.getElementById('m-spent-sub').textContent = `${vault.total_tx_count} settled TX(s) live`;
    document.getElementById('m-leases').textContent = `${activeCount} Active · ${revokedCount} Revoked`;
    document.getElementById('m-status').textContent = vault.paused ? 'PAUSED' : 'OPERATIONAL';
    document.getElementById('m-ledger').textContent = `Ledger #${ledgerRes.result.sequence.toLocaleString('en-US')}`;

    badge.className = 'badge badge-ok';
    badge.textContent = `Live Testnet · Protocol ${ledgerRes.result.protocolVersion || dep.protocolVersion} · ${vaultRes.ms}ms`;
    document.getElementById('overview-rpc-latency').textContent =
      `Live RPC verified (${vaultRes.ms}ms) · Ledger #${ledgerRes.result.sequence.toLocaleString('en-US')}`;
    notice.hidden = true;

    renderLeasesTable(leases);
  } catch (err) {
    // Graceful fallback to deployment snapshot if user's network blocks RPC
    badge.className = 'badge badge-warn';
    badge.textContent = 'RPC Offline (Snapshot Mode)';
    notice.hidden = false;
    notice.textContent = `Direct browser RPC to ${dep.rpcUrl} failed (${err.message}). Showing verified deployment snapshot; click Refresh Live RPC when network is reachable.`;

    document.getElementById('m-balance').textContent = formatXlm(dep.snapshotState.vaultBalanceStroops);
    document.getElementById('m-spent').textContent = formatXlm(dep.snapshotState.totalSpentStroops);
    document.getElementById('m-spent-sub').textContent = `${dep.snapshotState.totalTxCount} settled TX(s) (snapshot)`;
    document.getElementById('m-leases').textContent = '1 Active · 1 Revoked';
    document.getElementById('m-status').textContent = dep.snapshotState.paused ? 'PAUSED' : 'OPERATIONAL';
    renderLeasesTable([
      {
        id: 1,
        label: 'x402bot',
        revoked: false,
        per_tx_cap: 50_000_000n,
        epoch_spent: 40_000_000n,
        epoch_cap: 120_000_000n,
        total_spent: 40_000_000n,
        tx_count: 1n,
        tree_depth: 1,
        expires_at: BigInt(dep.snapshotState.lease1ExpiresAt),
      },
      {
        id: 2,
        label: 'killdemo',
        revoked: true,
        per_tx_cap: 50_000_000n,
        epoch_spent: 0n,
        epoch_cap: 100_000_000n,
        total_spent: 0n,
        tx_count: 0n,
        tree_depth: 1,
        expires_at: BigInt(dep.snapshotState.lease1ExpiresAt),
      },
    ]);
  } finally {
    btn.disabled = false;
  }
}

async function runSingleProbe(probe, btnEl) {
  const statusCell = document.getElementById(`probe-status-${probe.id}`);
  const hostCell = document.getElementById(`probe-host-${probe.id}`);
  if (btnEl) btnEl.disabled = true;
  statusCell.replaceChildren(el('span', { class: 'badge badge-neutral', text: 'Simulating...' }));

  try {
    const freshDeadline = Math.floor(Date.now() / 1000) + 600;
    const patchedXdr = patchDeadlineInXdr(probe.txXdrBase64, probe.deadlineByteOffset, freshDeadline);
    const { result, ms } = await rpcCall(DEPLOYMENT.rpcUrl, 'simulateTransaction', {
      transaction: patchedXdr,
    });
    const errText = String(result.error || 'No error returned');
    const matched = errText.toLowerCase().includes(probe.expectedErrorPattern.toLowerCase());

    statusCell.replaceChildren(
      el('span', {
        class: matched ? 'badge badge-ok' : 'badge badge-err',
        text: matched ? `BLOCKED ON-CHAIN (${ms}ms)` : `UNEXPECTED (${ms}ms)`,
      }),
    );
    hostCell.textContent = errText.split('\n')[0].slice(0, 220);
  } catch (err) {
    statusCell.replaceChildren(el('span', { class: 'badge badge-warn', text: 'RPC Error' }));
    hostCell.textContent = err.message;
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

async function runReceiptProbe(mode) {
  const box = document.getElementById('receipt-verify-output');
  box.className = 'verify-box';
  box.textContent = 'Executing live Soroban Testnet verify_receipt RPC call...';

  const xdr =
    mode === 'valid'
      ? DEPLOYMENT.rpcQueries.verifyReceiptValidXdr
      : DEPLOYMENT.rpcQueries.verifyReceiptTamperedXdr;

  try {
    const res = await simulateDecode(DEPLOYMENT.rpcUrl, xdr);
    if (!res.ok) throw new Error(res.error);
    const verified = Boolean(res.value);
    if (mode === 'valid' && verified) {
      box.className = 'verify-box is-ok mono';
      box.textContent = `LIVE TESTNET RESULT (${res.ms}ms): verify_receipt(lease=1, vendorA, 4.00 XLM, nullifier) => true  [BN254 Poseidon2 commitment MATCHED]`;
    } else if (mode === 'tampered' && !verified) {
      box.className = 'verify-box is-ok mono';
      box.textContent = `LIVE TESTNET RESULT (${res.ms}ms): verify_receipt(lease=1, vendorA, 3.9999999 XLM, nullifier) => false  [TAMPERED AMOUNT REJECTED]`;
    } else {
      box.className = 'verify-box is-err mono';
      box.textContent = `LIVE TESTNET RESULT (${res.ms}ms): unexpected return value ${String(verified)}`;
    }
  } catch (err) {
    box.className = 'verify-box is-err mono';
    box.textContent = `Live RPC error: ${err.message}`;
  }
}

async function bootstrap() {
  initTabs();
  const res = await fetch('./deployment.json');
  if (!res.ok) throw new Error(`Failed to load deployment.json (${res.status})`);
  DEPLOYMENT = await res.json();
  renderStaticDeployment(DEPLOYMENT);

  document.getElementById('btn-refresh-rpc').addEventListener('click', refreshLiveRpc);
  document.getElementById('btn-run-all-probes').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    await Promise.all(DEPLOYMENT.adversarialProbes.map((p) => runSingleProbe(p, null)));
    btn.disabled = false;
  });
  document.getElementById('btn-verify-valid').addEventListener('click', () => runReceiptProbe('valid'));
  document.getElementById('btn-verify-tampered').addEventListener('click', () => runReceiptProbe('tampered'));

  await refreshLiveRpc();
}

bootstrap().catch((err) => {
  const badge = document.getElementById('rpc-status-badge');
  badge.className = 'badge badge-err';
  badge.textContent = 'Init Error';
  const notice = document.getElementById('rpc-notice');
  notice.hidden = false;
  notice.textContent = `Bootstrap failed: ${err.message}`;
});
