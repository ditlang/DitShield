<?php
declare(strict_types=1);

require_once __DIR__ . '/DitShield.php';

function must(bool $cond, string $msg): void
{
    if (!$cond) {
        fwrite(STDERR, "FAIL: {$msg}\n");
        exit(1);
    }
}

$shield = new DitShield(new DitShieldConfig(maxRatePerWindow: 200));

$r1 = $shield->checkApi(port: 443, reqCount: 5);
must($r1->verdict === DitShield::ALLOW && $r1->score === 0, 'normal API should ALLOW');
echo "[ok] normal API -> {$r1->verdictName} (score={$r1->score})\n";

$r2 = $shield->checkApi(port: 443, reqCount: 12, portProbes: 3, netBurst: 2, authFails: 1, sessionId: 42, attackerSig: 0xBEEF);
must($r2->verdict === DitShield::HONEYPOT, 'scan burst should HONEYPOT');
echo "[ok] scan burst -> {$r2->verdictName} (score={$r2->score}, fake={$r2->decoyStatus}, tarpit={$r2->decoyTarpitMs}ms, tpl={$r2->decoyTemplate})\n";

$r3 = $shield->checkApi(port: 23, reqCount: 1);
must($r3->verdict === DitShield::DROP, 'port 23 should DROP');
echo "[ok] port 23 -> {$r3->verdictName}\n";

$shield->sandboxExec(128);
$shield->sandboxWipe();
must($shield->sandboxClean(), 'sandbox should be clean after wipe');
echo "[ok] ephemeral sandbox exec -> wipe -> clean\n";

must($shield->checkPackage(DitShield::DITP_MAGIC, DitShield::EFF_IO, 8, 16, 123, 123), 'IO pkg should pass');
must(!$shield->checkPackage(DitShield::DITP_MAGIC, DitShield::EFF_FS, 8, 16, 123, 123), 'undeclared FS pkg should fail');
echo "[ok] proof-carrying DITP gate (allow IO, block undeclared FS)\n";

echo "ok: DitShield PHP SDK example passed (honeypot_diverted={$shield->honeypotDiverted()})\n";
