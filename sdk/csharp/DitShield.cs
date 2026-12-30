using System.Runtime.InteropServices;

namespace DitShieldSdk;

public enum Verdict
{
    Allow = 0,
    Honeypot = 1,
    Drop = 2,
}

public sealed record DitShieldConfig(
    int WarnThresh = 40,
    int BlockThresh = 85,
    int MaxRatePerWindow = 100,
    int MaxTraps = 16,
    int MaxReqsPerSandbox = 1,
    int PortAllowMask = 1,
    int AllowedEffects = DitShield.EffIo | DitShield.EffNet,
    int MemLimitKb = 64,
    int DecoySeed = 42,
    bool EnableHoneypot = true
);

public sealed record DitShieldResult(
    Verdict Verdict,
    int Score,
    int DecoyStatus = 0,
    int DecoyTarpitMs = 0,
    int DecoyTemplate = 0
);

/// <summary>
/// Embeddable C# / .NET SDK wrapping libditshield.so via P/Invoke.
/// </summary>
public sealed class DitShield
{
    public const int EffIo = 1;
    public const int EffFs = 2;
    public const int EffTime = 4;
    public const int EffNet = 8;
    public const int DitpMagic = 1145656400; // 'DITP' BE (0x44495450)

    private const string LibName = "libditshield";

    [DllImport(LibName)] private static extern int dit_f1(int syscallId, int ringMode, int capMask);
    [DllImport(LibName)] private static extern int dit_f2(int port, int allowMask);
    [DllImport(LibName)] private static extern int dit_f3(int reqCount, int maxPerWindow);
    [DllImport(LibName)] private static extern int dit_f11(int badEcall, int portProbes, int netBurst, int fails);
    [DllImport(LibName)] private static extern int dit_f12(int score, int warnThresh, int blockThresh);
    [DllImport(LibName)] private static extern int dit_f14(int prevScore, int newScore);
    [DllImport(LibName)] private static extern int dit_f20(int maxTraps);
    [DllImport(LibName)] private static extern int dit_f21(int hp, int attackerSig);
    [DllImport(LibName)] private static extern int dit_f23(int hp);
    [DllImport(LibName)] private static extern int dit_f24(int hp);
    [DllImport(LibName)] private static extern int dit_f40(int seed);
    [DllImport(LibName)] private static extern int dit_f41(int decoy, int sessionId);
    [DllImport(LibName)] private static extern int dit_f42(int decoy);
    [DllImport(LibName)] private static extern int dit_f43(int decoy);
    [DllImport(LibName)] private static extern int dit_f44(int decoy);
    [DllImport(LibName)] private static extern int dit_f50(int maxReqs);
    [DllImport(LibName)] private static extern int dit_f51(int sb, int bytesWritten);
    [DllImport(LibName)] private static extern int dit_f52(int sb);
    [DllImport(LibName)] private static extern int dit_f53(int sb);
    [DllImport(LibName)] private static extern int dit_f61(int declaredEff, int allowedEff);
    [DllImport(LibName)] private static extern int dit_f62(int codeKb, int ramKb, int limitKb);
    [DllImport(LibName)] private static extern int dit_f63(int crcActual, int crcExpected);
    [DllImport(LibName)] private static extern int dit_f64(int magic, int effOk, int memOk, int crcOk);

    public DitShieldConfig Config { get; }
    private readonly int _hp;
    private readonly int _decoy;
    private readonly int _sb;
    private int _lastScore;

    public DitShield(DitShieldConfig? config = null)
    {
        Config = config ?? new DitShieldConfig();
        _hp = dit_f20(Config.MaxTraps);
        _decoy = dit_f40(Config.DecoySeed);
        _sb = dit_f50(Config.MaxReqsPerSandbox);
    }

    public DitShieldResult CheckApi(
        int syscallId = 10, int ringMode = 0, int capMask = 1, int port = 443, int reqCount = 1,
        int badEcall = 0, int portProbes = 0, int netBurst = 0, int authFails = 0,
        int sessionId = 0, int attackerSig = 0)
    {
        int scOk = dit_f1(syscallId, ringMode, capMask);
        int portOk = dit_f2(port, Config.PortAllowMask);
        int rateOk = dit_f3(reqCount, Config.MaxRatePerWindow);
        int score = dit_f11(badEcall, portProbes, netBurst, authFails);
        int cls = dit_f12(score, Config.WarnThresh, Config.BlockThresh);
        _lastScore = dit_f14(_lastScore, score);

        if (scOk == 0 || portOk == 0 || rateOk == 0 || cls == 2)
        {
            dit_f23(_hp);
            return new DitShieldResult(Verdict.Drop, score);
        }

        if (cls == 1)
        {
            if (!Config.EnableHoneypot)
            {
                dit_f23(_hp);
                return new DitShieldResult(Verdict.Drop, score);
            }
            dit_f21(_hp, attackerSig);
            dit_f41(_decoy, sessionId);
            return new DitShieldResult(
                Verdict.Honeypot,
                score,
                dit_f42(_decoy),
                dit_f43(_decoy),
                dit_f44(_decoy)
            );
        }

        return new DitShieldResult(Verdict.Allow, score);
    }

    public bool CheckPackage(int magic, int declaredEff, int codeKb, int ramKb, int crcActual, int crcExpected)
    {
        int effOk = dit_f61(declaredEff, Config.AllowedEffects);
        int memOk = dit_f62(codeKb, ramKb, Config.MemLimitKb);
        int crcOk = dit_f63(crcActual, crcExpected);
        return dit_f64(magic, effOk, memOk, crcOk) == 1;
    }

    public int SandboxExec(int bytesWritten) => dit_f51(_sb, bytesWritten);
    public int SandboxWipe() => dit_f52(_sb);
    public bool SandboxClean() => dit_f53(_sb) == 1;
    public int HoneypotDiverted() => dit_f24(_hp);
}
