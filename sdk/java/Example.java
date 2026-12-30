public final class Example {
    private static void must(boolean cond, String msg) {
        if (!cond) {
            System.err.println("FAIL: " + msg);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        DitShield.Config d = DitShield.Config.defaults();
        DitShield.Config cfg = new DitShield.Config(
            d.warnThresh(), d.blockThresh(), 200, d.maxTraps(),
            d.maxReqsPerSandbox(), d.portAllowMask(), d.allowedEffects(),
            d.memLimitKb(), d.decoySeed(), true
        );
        DitShield shield = new DitShield(cfg);

        var r1 = shield.checkApi(10, 0, 1, 443, 5, 0, 0, 0, 0, 0, 0);
        must(r1.verdict() == DitShield.ALLOW && r1.score() == 0, "normal API should ALLOW");
        System.out.printf("[ok] normal API -> %s (score=%d)%n", r1.verdictName(), r1.score());

        var r2 = shield.checkApi(10, 0, 1, 443, 12, 0, 3, 2, 1, 42, 0xBEEF);
        must(r2.verdict() == DitShield.HONEYPOT, "scan burst should HONEYPOT");
        System.out.printf("[ok] scan burst -> %s (score=%d, fake=%d, tarpit=%dms, tpl=%d)%n",
            r2.verdictName(), r2.score(), r2.decoyStatus(), r2.decoyTarpitMs(), r2.decoyTemplate());

        var r3 = shield.checkApi(10, 0, 1, 23, 1, 0, 0, 0, 0, 0, 0);
        must(r3.verdict() == DitShield.DROP, "port 23 should DROP");
        System.out.printf("[ok] port 23 -> %s%n", r3.verdictName());

        shield.sandboxExec(128);
        shield.sandboxWipe();
        must(shield.sandboxClean(), "sandbox should be clean after wipe");
        System.out.println("[ok] ephemeral sandbox exec -> wipe -> clean");

        must(shield.checkPackage(DitShield.DITP_MAGIC, DitShield.EFF_IO, 8, 16, 123, 123), "IO pkg should pass");
        must(!shield.checkPackage(DitShield.DITP_MAGIC, DitShield.EFF_FS, 8, 16, 123, 123), "undeclared FS pkg should fail");
        System.out.println("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)");

        System.out.printf("ok: DitShield Java SDK example passed (honeypot_diverted=%d)%n", shield.honeypotDiverted());
    }
}
