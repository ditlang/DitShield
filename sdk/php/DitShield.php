<?php
declare(strict_types=1);

/**
 * DitShield Embeddable PHP 8 SDK (zero Composer dependencies via ext-ffi).
 *
 * Usage (CLI):   php -d ffi.enable=1 sdk/php/example.php
 * Usage (FPM):   enable ffi.enable=preload or ffi.enable=1 in php.ini
 */
final class DitShieldConfig
{
    public function __construct(
        public int $warnThresh = 40,
        public int $blockThresh = 85,
        public int $maxRatePerWindow = 100,
        public int $maxTraps = 16,
        public int $maxReqsPerSandbox = 1,
        public int $portAllowMask = 1,
        public int $allowedEffects = DitShield::EFF_IO | DitShield::EFF_NET,
        public int $memLimitKb = 64,
        public int $decoySeed = 42,
        public bool $enableHoneypot = true,
    ) {}
}

final class DitShieldResult
{
    public function __construct(
        public readonly int $verdict,
        public readonly string $verdictName,
        public readonly int $score,
        public readonly int $decoyStatus = 0,
        public readonly int $decoyTarpitMs = 0,
        public readonly int $decoyTemplate = 0,
    ) {}
}

final class DitShield
{
    public const ALLOW = 0;
    public const HONEYPOT = 1;
    public const DROP = 2;

    public const EFF_IO = 1;
    public const EFF_FS = 2;
    public const EFF_TIME = 4;
    public const EFF_NET = 8;
    public const DITP_MAGIC = 1145656400; // 'DITP' BE (0x44495450)

    private const CDEF = <<<'C'
        int32_t dit_f1(int32_t syscall_id, int32_t ring_mode, int32_t cap_mask);
        int32_t dit_f2(int32_t port, int32_t allow_mask);
        int32_t dit_f3(int32_t req_count, int32_t max_per_window);
        int32_t dit_f11(int32_t bad_ecall, int32_t port_probes, int32_t net_burst, int32_t fails);
        int32_t dit_f12(int32_t score, int32_t warn_thresh, int32_t block_thresh);
        int32_t dit_f14(int32_t prev_score, int32_t new_score);
        int32_t dit_f20(int32_t max_traps);
        int32_t dit_f21(int32_t hp, int32_t attacker_sig);
        int32_t dit_f23(int32_t hp);
        int32_t dit_f24(int32_t hp);
        int32_t dit_f40(int32_t seed);
        int32_t dit_f41(int32_t decoy, int32_t session_id);
        int32_t dit_f42(int32_t decoy);
        int32_t dit_f43(int32_t decoy);
        int32_t dit_f44(int32_t decoy);
        int32_t dit_f50(int32_t max_reqs);
        int32_t dit_f51(int32_t sb, int32_t bytes_written);
        int32_t dit_f52(int32_t sb);
        int32_t dit_f53(int32_t sb);
        int32_t dit_f61(int32_t declared_eff, int32_t allowed_eff);
        int32_t dit_f62(int32_t code_kb, int32_t ram_kb, int32_t limit_kb);
        int32_t dit_f63(int32_t crc_actual, int32_t crc_expected);
        int32_t dit_f64(int32_t magic, int32_t eff_ok, int32_t mem_ok, int32_t crc_ok);
    C;

    private \FFI $ffi;
    private int $hp;
    private int $decoy;
    private int $sb;
    private int $lastScore = 0;
    public readonly DitShieldConfig $config;

    public function __construct(?DitShieldConfig $config = null, ?string $libPath = null)
    {
        if (!extension_loaded('ffi')) {
            throw new \RuntimeException('PHP FFI extension is required (ext-ffi).');
        }
        $this->config = $config ?? new DitShieldConfig();
        $path = $libPath ?? (getenv('DITSHIELD_LIB') ?: dirname(__DIR__, 2) . '/build/sdk/libditshield.so');
        if (!is_file($path)) {
            throw new \RuntimeException("libditshield.so not found at {$path}. Run './ditshield sdk' first.");
        }
        $this->ffi = \FFI::cdef(self::CDEF, $path);
        $this->hp = $this->ffi->dit_f20($this->config->maxTraps);
        $this->decoy = $this->ffi->dit_f40($this->config->decoySeed);
        $this->sb = $this->ffi->dit_f50($this->config->maxReqsPerSandbox);
    }

    public function checkApi(
        int $syscallId = 10,
        int $ringMode = 0,
        int $capMask = 1,
        int $port = 443,
        int $reqCount = 1,
        int $badEcall = 0,
        int $portProbes = 0,
        int $netBurst = 0,
        int $authFails = 0,
        int $sessionId = 0,
        int $attackerSig = 0,
    ): DitShieldResult {
        $scOk = $this->ffi->dit_f1($syscallId, $ringMode, $capMask);
        $portOk = $this->ffi->dit_f2($port, $this->config->portAllowMask);
        $rateOk = $this->ffi->dit_f3($reqCount, $this->config->maxRatePerWindow);
        $score = $this->ffi->dit_f11($badEcall, $portProbes, $netBurst, $authFails);
        $cls = $this->ffi->dit_f12($score, $this->config->warnThresh, $this->config->blockThresh);
        $this->lastScore = $this->ffi->dit_f14($this->lastScore, $score);

        if (!$scOk || !$portOk || !$rateOk || $cls === 2) {
            $this->ffi->dit_f23($this->hp);
            return new DitShieldResult(self::DROP, 'DROP', $score);
        }

        if ($cls === 1) {
            if (!$this->config->enableHoneypot) {
                $this->ffi->dit_f23($this->hp);
                return new DitShieldResult(self::DROP, 'DROP', $score);
            }
            $this->ffi->dit_f21($this->hp, $attackerSig);
            $this->ffi->dit_f41($this->decoy, $sessionId);
            return new DitShieldResult(
                self::HONEYPOT,
                'HONEYPOT',
                $score,
                $this->ffi->dit_f42($this->decoy),
                $this->ffi->dit_f43($this->decoy),
                $this->ffi->dit_f44($this->decoy),
            );
        }

        return new DitShieldResult(self::ALLOW, 'ALLOW', $score);
    }

    public function checkPackage(
        int $magic,
        int $declaredEff,
        int $codeKb,
        int $ramKb,
        int $crcActual,
        int $crcExpected,
    ): bool {
        $effOk = $this->ffi->dit_f61($declaredEff, $this->config->allowedEffects);
        $memOk = $this->ffi->dit_f62($codeKb, $ramKb, $this->config->memLimitKb);
        $crcOk = $this->ffi->dit_f63($crcActual, $crcExpected);
        return $this->ffi->dit_f64($magic, $effOk, $memOk, $crcOk) === 1;
    }

    public function sandboxExec(int $bytesWritten): int
    {
        return $this->ffi->dit_f51($this->sb, $bytesWritten);
    }

    public function sandboxWipe(): int
    {
        return $this->ffi->dit_f52($this->sb);
    }

    public function sandboxClean(): bool
    {
        return $this->ffi->dit_f53($this->sb) === 1;
    }

    public function honeypotDiverted(): int
    {
        return $this->ffi->dit_f24($this->hp);
    }
}
