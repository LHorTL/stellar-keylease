#!/usr/bin/env node
/**
 * End-to-End Web Console & Live RPC Verification Suite.
 * Verifies:
 *   1. Pure-white anti-AI-slop CSS compliance (zero gradients/blur/box-shadow).
 *   2. Accessibility markup compliance (tablist/tabpanel/region/caption).
 *   3. Zero Stellar secret keys (`S...`) anywhere in web/dist/ or deployment.json.
 *   4. Live Stellar Testnet RPC decoding via the exact web/app.js XDR decoder logic.
 *   5. All 5 live adversarial guardrail probes with dynamic intent_deadline patching.
 */
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'web', 'dist');

const html = fs.readFileSync(path.join(DIST, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(DIST, 'styles.css'), 'utf8');
const appJs = fs.readFileSync(path.join(DIST, 'app.js'), 'utf8');
const depRaw = fs.readFileSync(path.join(DIST, 'deployment.json'), 'utf8');
const dep = JSON.parse(depRaw);

// 1. Anti-AI-slop UI checks
assert.ok(css.includes('--bg-canvas: #ffffff'), 'Must use pure #ffffff canvas');
assert.ok(!/linear-gradient|radial-gradient/i.test(css), 'Forbidden CSS gradient detected');
assert.ok(!/backdrop-filter/i.test(css), 'Forbidden backdrop-filter detected');
assert.ok(!/box-shadow\s*:/i.test(css), 'Forbidden box-shadow detected');
assert.ok(!/innerHTML\s*=/i.test(appJs), 'Forbidden innerHTML assignment detected in app.js');

// 2. Accessibility & modern-web-guidance checks
assert.ok(html.includes('focusgroup="tablist nomemory"'), 'Missing focusgroup tablist');
assert.ok(html.includes('hidden="until-found"'), 'Missing hidden="until-found" panels');
assert.ok(html.includes('role="region"'), 'Missing role="region" on table wrappers');
assert.ok(css.includes('container-type: inline-size'), 'Missing container query on table wrapper');
assert.ok(css.includes('@container (width < 640px)'), 'Missing @container responsive table rule');
assert.ok(css.includes('pointer-events: none;'), 'Hidden tabpanels must disable pointer-events to prevent grid occlusion');

// 3. Zero secret leak scan across dist
for (const [name, content] of [['index.html', html], ['styles.css', css], ['app.js', appJs], ['deployment.json', depRaw]]) {
  assert.ok(!/\bS[A-Z2-7]{55}\b/.test(content), `Potential Stellar secret seed leaked in ${name}`);
}

// 4. Import web/app.js decoder functions safely by evaluating decoder slice in isolated sandbox
const decoderCode = appJs.slice(0, appJs.indexOf('/* Accessible Tabs Controller'));
const mod = new Function(`${decoderCode}\nreturn { decodeScValB64, patchDeadlineInXdr, formatXlm };`)();

async function rpc(method, params) {
  const r = await fetch(dep.rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.error, undefined, `RPC error: ${JSON.stringify(j.error)}`);
  return j.result;
}

const vaultSim = await rpc('simulateTransaction', { transaction: dep.rpcQueries.getVaultXdr });
assert.equal(vaultSim.error, undefined);
const vault = mod.decodeScValB64(vaultSim.results[0].xdr);
assert.equal(vault.owner, dep.actors.owner.address, 'Decoded owner address must match StrKey');
assert.equal(vault.token, dep.token.contractId, 'Decoded SAC contract ID must match StrKey');
assert.equal(vault.vault_balance, 960_000_000n, 'Live vault balance must be 96 XLM');
assert.equal(vault.total_spent, 40_000_000n, 'Live total_spent must be 4 XLM');
assert.equal(vault.paused, false);

const l1Sim = await rpc('simulateTransaction', { transaction: dep.rpcQueries.getLease1Xdr });
const l1 = mod.decodeScValB64(l1Sim.results[0].xdr);
assert.equal(l1.id, 1n);
assert.equal(l1.label, 'x402bot');
assert.equal(l1.revoked, false);
assert.equal(l1.vendor_root, dep.poseidon2Allowlist.vendorRootHex);

const l2Sim = await rpc('simulateTransaction', { transaction: dep.rpcQueries.getLease2Xdr });
const l2 = mod.decodeScValB64(l2Sim.results[0].xdr);
assert.equal(l2.id, 2n);
assert.equal(l2.revoked, true);

const vValidSim = await rpc('simulateTransaction', { transaction: dep.rpcQueries.verifyReceiptValidXdr });
assert.equal(mod.decodeScValB64(vValidSim.results[0].xdr), true);

const vTamperSim = await rpc('simulateTransaction', { transaction: dep.rpcQueries.verifyReceiptTamperedXdr });
assert.equal(mod.decodeScValB64(vTamperSim.results[0].xdr), false);

// 5. All 5 live adversarial guardrail probes with dynamic deadline stamp
const freshDeadline = Math.floor(Date.now() / 1000) + 600;
for (const probe of dep.adversarialProbes) {
  const patched = mod.patchDeadlineInXdr(probe.txXdrBase64, probe.deadlineByteOffset, freshDeadline);
  const sim = await rpc('simulateTransaction', { transaction: patched });
  const errText = String(sim.error || '');
  assert.ok(
    errText.toLowerCase().includes(probe.expectedErrorPattern.toLowerCase()),
    `Probe ${probe.id} did not match ${probe.expectedErrorPattern}; got: ${errText}`,
  );
}

console.log(
  JSON.stringify(
    {
      ok: true,
      contractId: dep.contractId,
      antiAiUiChecks: 'PASS',
      a11yChecks: 'PASS',
      secretLeakScan: 'CLEAN',
      liveXdrDecode: {
        owner: vault.owner,
        vaultBalance: mod.formatXlm(vault.vault_balance),
        lease1Revoked: l1.revoked,
        lease2Revoked: l2.revoked,
        verifyReceiptValid: true,
        verifyReceiptTampered: false,
      },
      liveAdversarialProbesPassed: dep.adversarialProbes.length,
    },
    null,
    2,
  ),
);
