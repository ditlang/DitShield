using DitShieldSdk;

static void Must(bool cond, string msg)
{
    if (!cond) { Console.Error.WriteLine($"FAIL: {msg}"); Environment.Exit(1); }
}

var shield = new DitShield(new DitShieldConfig(MaxRatePerWindow: 200));

var r1 = shield.CheckApi(port: 443, reqCount: 5);
Must(r1.Verdict == Verdict.Allow && r1.Score == 0, "normal API should ALLOW");
Console.WriteLine($"[ok] normal API -> {r1.Verdict.ToString().ToUpper()} (score={r1.Score})");

var r2 = shield.CheckApi(port: 443, reqCount: 12, portProbes: 3, netBurst: 2, authFails: 1, sessionId: 42, attackerSig: 0xBEEF);
Must(r2.Verdict == Verdict.Honeypot, "scan burst should HONEYPOT");
Console.WriteLine($"[ok] scan burst -> {r2.Verdict.ToString().ToUpper()} (score={r2.Score}, fake={r2.DecoyStatus}, tarpit={r2.DecoyTarpitMs}ms, tpl={r2.DecoyTemplate})");

var r3 = shield.CheckApi(port: 23, reqCount: 1);
Must(r3.Verdict == Verdict.Drop, "port 23 should DROP");
Console.WriteLine($"[ok] port 23 -> {r3.Verdict.ToString().ToUpper()}");

shield.SandboxExec(128);
shield.SandboxWipe();
Must(shield.SandboxClean(), "sandbox should be clean after wipe");
Console.WriteLine("[ok] ephemeral sandbox exec -> wipe -> clean");

Must(shield.CheckPackage(DitShield.DitpMagic, DitShield.EffIo, 8, 16, 123, 123), "IO pkg should pass");
Must(!shield.CheckPackage(DitShield.DitpMagic, DitShield.EffFs, 8, 16, 123, 123), "undeclared FS pkg should fail");
Console.WriteLine("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)");

Console.WriteLine($"ok: DitShield C# SDK example passed (honeypot_diverted={shield.HoneypotDiverted()})");
