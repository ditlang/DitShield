/**
 * DitShield Embeddable Node.js / TypeScript SDK (loads build/sdk/libditshield.so via koffi).
 *
 * Install FFI loader in your app:  npm install koffi
 * Build shared library first:       ./ditshield sdk
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

export const ALLOW = 0;
export const HONEYPOT = 1;
export const DROP = 2;

export const EFF_IO = 1;
export const EFF_FS = 2;
export const EFF_TIME = 4;
export const EFF_NET = 8;
export const DITP_MAGIC = 1145656400; // 'DITP' BE (0x44495450)

const VERDICT_NAMES = ['ALLOW', 'HONEYPOT', 'DROP'];

export function defaultConfig() {
  return {
    warnThresh: 40,
    blockThresh: 85,
    maxRatePerWindow: 100,
    maxTraps: 16,
    maxReqsPerSandbox: 1,
    portAllowMask: 1,
    allowedEffects: EFF_IO | EFF_NET,
    memLimitKb: 64,
    decoySeed: 42,
    enableHoneypot: true,
  };
}

function loadKoffi() {
  try {
    return require('koffi');
  } catch {
    throw new Error("Node.js FFI loader 'koffi' is required. Run: npm install koffi");
  }
}

export class DitShield {
  constructor(config = {}, libPath = undefined) {
    this.config = { ...defaultConfig(), ...config };
    const resolved =
      libPath ||
      process.env.DITSHIELD_LIB ||
      path.resolve(__dirname, '../../build/sdk/libditshield.so');
    if (!fs.existsSync(resolved)) {
      throw new Error(`libditshield.so not found at ${resolved}. Run './ditshield sdk' first.`);
    }

    const koffi = loadKoffi();
    const lib = koffi.load(resolved);
    this._fn = {
      dit_f1: lib.func('int dit_f1(int, int, int)'),
      dit_f2: lib.func('int dit_f2(int, int)'),
      dit_f3: lib.func('int dit_f3(int, int)'),
      dit_f11: lib.func('int dit_f11(int, int, int, int)'),
      dit_f12: lib.func('int dit_f12(int, int, int)'),
      dit_f14: lib.func('int dit_f14(int, int)'),
      dit_f20: lib.func('int dit_f20(int)'),
      dit_f21: lib.func('int dit_f21(int, int)'),
      dit_f23: lib.func('int dit_f23(int)'),
      dit_f24: lib.func('int dit_f24(int)'),
      dit_f40: lib.func('int dit_f40(int)'),
      dit_f41: lib.func('int dit_f41(int, int)'),
      dit_f42: lib.func('int dit_f42(int)'),
      dit_f43: lib.func('int dit_f43(int)'),
      dit_f44: lib.func('int dit_f44(int)'),
      dit_f50: lib.func('int dit_f50(int)'),
      dit_f51: lib.func('int dit_f51(int, int)'),
      dit_f52: lib.func('int dit_f52(int)'),
      dit_f53: lib.func('int dit_f53(int)'),
      dit_f61: lib.func('int dit_f61(int, int)'),
      dit_f62: lib.func('int dit_f62(int, int, int)'),
      dit_f63: lib.func('int dit_f63(int, int)'),
      dit_f64: lib.func('int dit_f64(int, int, int, int)'),
    };

    this._hp = this._fn.dit_f20(this.config.maxTraps);
    this._decoy = this._fn.dit_f40(this.config.decoySeed);
    this._sb = this._fn.dit_f50(this.config.maxReqsPerSandbox);
    this._lastScore = 0;
  }

  checkApi(req = {}) {
    const {
      syscallId = 10, ringMode = 0, capMask = 1, port = 443, reqCount = 1,
      badEcall = 0, portProbes = 0, netBurst = 0, authFails = 0,
      sessionId = 0, attackerSig = 0,
    } = req;

    const scOk = this._fn.dit_f1(syscallId, ringMode, capMask);
    const portOk = this._fn.dit_f2(port, this.config.portAllowMask);
    const rateOk = this._fn.dit_f3(reqCount, this.config.maxRatePerWindow);
    const score = this._fn.dit_f11(badEcall, portProbes, netBurst, authFails);
    const cls = this._fn.dit_f12(score, this.config.warnThresh, this.config.blockThresh);
    this._lastScore = this._fn.dit_f14(this._lastScore, score);

    if (!scOk || !portOk || !rateOk || cls === 2) {
      this._fn.dit_f23(this._hp);
      return { verdict: DROP, verdictName: VERDICT_NAMES[DROP], score, decoyStatus: 0, decoyTarpitMs: 0, decoyTemplate: 0 };
    }
    if (cls === 1) {
      if (!this.config.enableHoneypot) {
        this._fn.dit_f23(this._hp);
        return { verdict: DROP, verdictName: VERDICT_NAMES[DROP], score, decoyStatus: 0, decoyTarpitMs: 0, decoyTemplate: 0 };
      }
      this._fn.dit_f21(this._hp, attackerSig);
      this._fn.dit_f41(this._decoy, sessionId);
      return {
        verdict: HONEYPOT,
        verdictName: VERDICT_NAMES[HONEYPOT],
        score,
        decoyStatus: this._fn.dit_f42(this._decoy),
        decoyTarpitMs: this._fn.dit_f43(this._decoy),
        decoyTemplate: this._fn.dit_f44(this._decoy),
      };
    }
    return { verdict: ALLOW, verdictName: VERDICT_NAMES[ALLOW], score, decoyStatus: 0, decoyTarpitMs: 0, decoyTemplate: 0 };
  }

  checkPackage(magic, declaredEff, codeKb, ramKb, crcActual, crcExpected) {
    const effOk = this._fn.dit_f61(declaredEff, this.config.allowedEffects);
    const memOk = this._fn.dit_f62(codeKb, ramKb, this.config.memLimitKb);
    const crcOk = this._fn.dit_f63(crcActual, crcExpected);
    return this._fn.dit_f64(magic, effOk, memOk, crcOk) === 1;
  }

  sandboxExec(bytesWritten) { return this._fn.dit_f51(this._sb, bytesWritten); }
  sandboxWipe() { return this._fn.dit_f52(this._sb); }
  sandboxClean() { return this._fn.dit_f53(this._sb) === 1; }
  honeypotDiverted() { return this._fn.dit_f24(this._hp); }
}
