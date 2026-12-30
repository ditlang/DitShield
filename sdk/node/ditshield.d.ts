export const ALLOW = 0;
export const HONEYPOT = 1;
export const DROP = 2;

export const EFF_IO = 1;
export const EFF_FS = 2;
export const EFF_TIME = 4;
export const EFF_NET = 8;
export const DITP_MAGIC = 1145656400; // 'DITP' BE (0x44495450)

export interface DitShieldConfig {
  warnThresh?: number;
  blockThresh?: number;
  maxRatePerWindow?: number;
  maxTraps?: number;
  maxReqsPerSandbox?: number;
  portAllowMask?: number;
  allowedEffects?: number;
  memLimitKb?: number;
  decoySeed?: number;
  enableHoneypot?: boolean;
}

export interface DitShieldRequest {
  syscallId?: number;
  ringMode?: number;
  capMask?: number;
  port?: number;
  reqCount?: number;
  badEcall?: number;
  portProbes?: number;
  netBurst?: number;
  authFails?: number;
  sessionId?: number;
  attackerSig?: number;
}

export interface DitShieldResult {
  verdict: 0 | 1 | 2;
  verdictName: 'ALLOW' | 'HONEYPOT' | 'DROP';
  score: number;
  decoyStatus: number;
  decoyTarpitMs: number;
  decoyTemplate: number;
}

export function defaultConfig(): Required<DitShieldConfig>;

export class DitShield {
  readonly config: Required<DitShieldConfig>;
  constructor(config?: DitShieldConfig, libPath?: string);
  checkApi(req?: DitShieldRequest): DitShieldResult;
  checkPackage(
    magic: number,
    declaredEff: number,
    codeKb: number,
    ramKb: number,
    crcActual: number,
    crcExpected: number
  ): boolean;
  sandboxExec(bytesWritten: number): number;
  sandboxWipe(): number;
  sandboxClean(): boolean;
  honeypotDiverted(): number;
}
