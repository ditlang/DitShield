import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * DitShield Embeddable Java 21 SDK (zero external dependencies via Panama FFM).
 *
 * Compile & run:
 *   javac --enable-preview --release 21 sdk/java/DitShield.java sdk/java/Example.java
 *   java --enable-preview --enable-native-access=ALL-UNNAMED -cp sdk/java Example
 */
public final class DitShield {
    public static final int ALLOW = 0;
    public static final int HONEYPOT = 1;
    public static final int DROP = 2;

    public static final int EFF_IO = 1;
    public static final int EFF_FS = 2;
    public static final int EFF_TIME = 4;
    public static final int EFF_NET = 8;
    public static final int DITP_MAGIC = 1145656400; // 'DITP' BE (0x44495450)

    public record Config(
        int warnThresh,
        int blockThresh,
        int maxRatePerWindow,
        int maxTraps,
        int maxReqsPerSandbox,
        int portAllowMask,
        int allowedEffects,
        int memLimitKb,
        int decoySeed,
        boolean enableHoneypot
    ) {
        public static Config defaults() {
            return new Config(40, 85, 100, 16, 1, 1, EFF_IO | EFF_NET, 64, 42, true);
        }
    }

    public record Result(
        int verdict,
        String verdictName,
        int score,
        int decoyStatus,
        int decoyTarpitMs,
        int decoyTemplate
    ) {}

    private final Config config;
    private final SymbolLookup lookup;
    private final Linker linker = Linker.nativeLinker();
    private final int hp;
    private final int decoy;
    private final int sb;
    private int lastScore = 0;

    private final MethodHandle f1, f2, f3, f11, f12, f14;
    private final MethodHandle f20, f21, f23, f24;
    private final MethodHandle f40, f41, f42, f43, f44;
    private final MethodHandle f50, f51, f52, f53;
    private final MethodHandle f61, f62, f63, f64;

    private MethodHandle bind(String name, int argCount) {
        MemoryLayout[] args = new MemoryLayout[argCount];
        for (int i = 0; i < argCount; i++) args[i] = ValueLayout.JAVA_INT;
        MemorySegment sym = lookup.find(name)
            .orElseThrow(() -> new UnsatisfiedLinkError("Missing symbol: " + name));
        return linker.downcallHandle(sym, FunctionDescriptor.of(ValueLayout.JAVA_INT, args));
    }

    public DitShield() {
        this(Config.defaults(), null);
    }

    public DitShield(Config config) {
        this(config, null);
    }

    public DitShield(Config config, Path libPath) {
        this.config = config != null ? config : Config.defaults();
        String env = System.getenv("DITSHIELD_LIB");
        Path resolved = libPath != null ? libPath
            : (env != null && !env.isBlank()) ? Path.of(env)
            : Path.of("build/sdk/libditshield.so").toAbsolutePath();
        if (!Files.exists(resolved)) {
            throw new IllegalStateException("libditshield.so not found at " + resolved + ". Run './ditshield sdk' first.");
        }
        this.lookup = SymbolLookup.libraryLookup(resolved, Arena.global());
        this.f1 = bind("dit_f1", 3);
        this.f2 = bind("dit_f2", 2);
        this.f3 = bind("dit_f3", 2);
        this.f11 = bind("dit_f11", 4);
        this.f12 = bind("dit_f12", 3);
        this.f14 = bind("dit_f14", 2);
        this.f20 = bind("dit_f20", 1);
        this.f21 = bind("dit_f21", 2);
        this.f23 = bind("dit_f23", 1);
        this.f24 = bind("dit_f24", 1);
        this.f40 = bind("dit_f40", 1);
        this.f41 = bind("dit_f41", 2);
        this.f42 = bind("dit_f42", 1);
        this.f43 = bind("dit_f43", 1);
        this.f44 = bind("dit_f44", 1);
        this.f50 = bind("dit_f50", 1);
        this.f51 = bind("dit_f51", 2);
        this.f52 = bind("dit_f52", 1);
        this.f53 = bind("dit_f53", 1);
        this.f61 = bind("dit_f61", 2);
        this.f62 = bind("dit_f62", 3);
        this.f63 = bind("dit_f63", 2);
        this.f64 = bind("dit_f64", 4);

        try {
            this.hp = (int) f20.invokeExact(this.config.maxTraps());
            this.decoy = (int) f40.invokeExact(this.config.decoySeed());
            this.sb = (int) f50.invokeExact(this.config.maxReqsPerSandbox());
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public Result checkApi(
        int syscallId, int ringMode, int capMask, int port, int reqCount,
        int badEcall, int portProbes, int netBurst, int authFails,
        int sessionId, int attackerSig
    ) {
        try {
            int scOk = (int) f1.invokeExact(syscallId, ringMode, capMask);
            int portOk = (int) f2.invokeExact(port, config.portAllowMask());
            int rateOk = (int) f3.invokeExact(reqCount, config.maxRatePerWindow());
            int score = (int) f11.invokeExact(badEcall, portProbes, netBurst, authFails);
            int cls = (int) f12.invokeExact(score, config.warnThresh(), config.blockThresh());
            lastScore = (int) f14.invokeExact(lastScore, score);

            if (scOk == 0 || portOk == 0 || rateOk == 0 || cls == 2) {
                int _ignored = (int) f23.invokeExact(hp);
                return new Result(DROP, "DROP", score, 0, 0, 0);
            }
            if (cls == 1) {
                if (!config.enableHoneypot()) {
                    int _ignored = (int) f23.invokeExact(hp);
                    return new Result(DROP, "DROP", score, 0, 0, 0);
                }
                int _h = (int) f21.invokeExact(hp, attackerSig);
                int _d = (int) f41.invokeExact(decoy, sessionId);
                return new Result(
                    HONEYPOT, "HONEYPOT", score,
                    (int) f42.invokeExact(decoy),
                    (int) f43.invokeExact(decoy),
                    (int) f44.invokeExact(decoy)
                );
            }
            return new Result(ALLOW, "ALLOW", score, 0, 0, 0);
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public boolean checkPackage(int magic, int declaredEff, int codeKb, int ramKb, int crcActual, int crcExpected) {
        try {
            int effOk = (int) f61.invokeExact(declaredEff, config.allowedEffects());
            int memOk = (int) f62.invokeExact(codeKb, ramKb, config.memLimitKb());
            int crcOk = (int) f63.invokeExact(crcActual, crcExpected);
            return ((int) f64.invokeExact(magic, effOk, memOk, crcOk)) == 1;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public int sandboxExec(int bytesWritten) {
        try { return (int) f51.invokeExact(sb, bytesWritten); } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public int sandboxWipe() {
        try { return (int) f52.invokeExact(sb); } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public boolean sandboxClean() {
        try { return ((int) f53.invokeExact(sb)) == 1; } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public int honeypotDiverted() {
        try { return (int) f24.invokeExact(hp); } catch (Throwable t) { throw new RuntimeException(t); }
    }
}
