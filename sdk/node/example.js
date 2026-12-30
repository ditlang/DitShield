import assert from 'node:assert/strict';
import { ALLOW, HONEYPOT, DROP, EFF_IO, EFF_FS, DITP_MAGIC, DitShield } from './ditshield.js';

const shield = new DitShield({ maxRatePerWindow: 200 });

const r1 = shield.checkApi({ port: 443, reqCount: 5 });
assert.equal(r1.verdict, ALLOW);
assert.equal(r1.score, 0);
console.log(`[ok] normal API -> ${r1.verdictName} (score=${r1.score})`);

const r2 = shield.checkApi({ port: 443, reqCount: 12, portProbes: 3, netBurst: 2, authFails: 1, sessionId: 42, attackerSig: 0xBEEF });
assert.equal(r2.verdict, HONEYPOT);
console.log(`[ok] scan burst -> ${r2.verdictName} (score=${r2.score}, fake=${r2.decoyStatus}, tarpit=${r2.decoyTarpitMs}ms, tpl=${r2.decoyTemplate})`);

const r3 = shield.checkApi({ port: 23, reqCount: 1 });
assert.equal(r3.verdict, DROP);
console.log(`[ok] port 23 -> ${r3.verdictName}`);

shield.sandboxExec(128);
shield.sandboxWipe();
assert.equal(shield.sandboxClean(), true);
console.log('[ok] ephemeral sandbox exec -> wipe -> clean');

assert.equal(shield.checkPackage(DITP_MAGIC, EFF_IO, 8, 16, 123, 123), true);
assert.equal(shield.checkPackage(DITP_MAGIC, EFF_FS, 8, 16, 123, 123), false);
console.log('[ok] proof-carrying DITP gate (allow IO, block undeclared FS)');

console.log(`ok: DitShield Node.js SDK example passed (honeypot_diverted=${shield.honeypotDiverted()})`);
