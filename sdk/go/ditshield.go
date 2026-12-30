// Package ditshield provides an embeddable Go SDK for the compiled pure-Dit
// DitShield security microkernel (libditshield.a / ditshield_sdk.h).
package ditshield

/*
#cgo CFLAGS: -I${SRCDIR}/../../build/sdk
#cgo LDFLAGS: ${SRCDIR}/../../build/sdk/libditshield.a
#include "ditshield_sdk.h"
*/
import "C"

type Verdict int32

const (
	Allow    Verdict = C.DITSHIELD_ALLOW
	Honeypot Verdict = C.DITSHIELD_HONEYPOT
	Drop     Verdict = C.DITSHIELD_DROP
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "ALLOW"
	case Honeypot:
		return "HONEYPOT"
	case Drop:
		return "DROP"
	default:
		return "UNKNOWN"
	}
}

const (
	EffIO     int32 = C.DITSHIELD_EFF_IO
	EffFS     int32 = C.DITSHIELD_EFF_FS
	EffTime   int32 = C.DITSHIELD_EFF_TIME
	EffNet    int32 = C.DITSHIELD_EFF_NET
	DITPMagic int32 = C.DITSHIELD_DITP_MAGIC
)

// Config holds tunable DitShield policy, scorer, honeypot, and sandbox options.
type Config struct {
	WarnThresh        int32
	BlockThresh       int32
	MaxRatePerWindow  int32
	MaxTraps          int32
	MaxReqsPerSandbox int32
	PortAllowMask     int32
	AllowedEffects    int32
	MemLimitKB        int32
	DecoySeed         int32
	EnableHoneypot    bool
}

// DefaultConfig returns sensible production-oriented defaults.
func DefaultConfig() Config {
	return Config{
		WarnThresh:        40,
		BlockThresh:       85,
		MaxRatePerWindow:  100,
		MaxTraps:          16,
		MaxReqsPerSandbox: 1,
		PortAllowMask:     1,
		AllowedEffects:    EffIO | EffNet,
		MemLimitKB:        64,
		DecoySeed:         42,
		EnableHoneypot:    true,
	}
}

// Request describes a single incoming API request or agent action.
type Request struct {
	SyscallID   int32
	RingMode    int32
	CapMask     int32
	Port        int32
	ReqCount    int32
	BadEcall    int32
	PortProbes  int32
	NetBurst    int32
	AuthFails   int32
	SessionID   int32
	AttackerSig int32
}

// Result contains the decision verdict, anomaly score, and decoy hints.
type Result struct {
	Verdict       Verdict
	Score         int32
	DecoyStatus   int32
	DecoyTarpitMS int32
	DecoyTemplate int32
}

// Shield wraps a live DitShield engine instance.
type Shield struct {
	inner C.DitShield
}

// New initializes a DitShield instance. Pass nil to use DefaultConfig().
func New(cfg *Config) *Shield {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	}
	hp := C.int32_t(0)
	if c.EnableHoneypot {
		hp = 1
	}
	ccfg := C.DitShieldConfig{
		warn_thresh:          C.int32_t(c.WarnThresh),
		block_thresh:         C.int32_t(c.BlockThresh),
		max_rate_per_window:  C.int32_t(c.MaxRatePerWindow),
		max_traps:            C.int32_t(c.MaxTraps),
		max_reqs_per_sandbox: C.int32_t(c.MaxReqsPerSandbox),
		port_allow_mask:      C.int32_t(c.PortAllowMask),
		allowed_effects:      C.int32_t(c.AllowedEffects),
		mem_limit_kb:         C.int32_t(c.MemLimitKB),
		decoy_seed:           C.int32_t(c.DecoySeed),
		enable_honeypot:      hp,
	}
	s := &Shield{}
	C.ditshield_init(&s.inner, &ccfg)
	return s
}

// CheckAPI evaluates an incoming request and returns ALLOW, HONEYPOT, or DROP.
func (s *Shield) CheckAPI(req Request) Result {
	sc := req.SyscallID
	if sc == 0 {
		sc = 10
	}
	capMask := req.CapMask
	if capMask == 0 {
		capMask = 1
	}
	port := req.Port
	if port == 0 {
		port = 443
	}
	rc := req.ReqCount
	if rc == 0 {
		rc = 1
	}
	creq := C.DitShieldRequest{
		syscall_id:   C.int32_t(sc),
		ring_mode:    C.int32_t(req.RingMode),
		cap_mask:     C.int32_t(capMask),
		port:         C.int32_t(port),
		req_count:    C.int32_t(rc),
		bad_ecall:    C.int32_t(req.BadEcall),
		port_probes:  C.int32_t(req.PortProbes),
		net_burst:    C.int32_t(req.NetBurst),
		auth_fails:   C.int32_t(req.AuthFails),
		session_id:   C.int32_t(req.SessionID),
		attacker_sig: C.int32_t(req.AttackerSig),
	}
	res := C.ditshield_check_api(&s.inner, &creq)
	return Result{
		Verdict:       Verdict(res.verdict),
		Score:         int32(res.score),
		DecoyStatus:   int32(res.decoy_status),
		DecoyTarpitMS: int32(res.decoy_tarpit_ms),
		DecoyTemplate: int32(res.decoy_template),
	}
}

// CheckPackage validates a proof-carrying DITP package header.
func (s *Shield) CheckPackage(magic, declaredEff, codeKB, ramKB, crcActual, crcExpected int32) bool {
	return C.ditshield_check_package(
		&s.inner,
		C.int32_t(magic),
		C.int32_t(declaredEff),
		C.int32_t(codeKB),
		C.int32_t(ramKB),
		C.int32_t(crcActual),
		C.int32_t(crcExpected),
	) == 1
}

// SandboxExec executes one ephemeral step inside the single-use sandbox.
func (s *Shield) SandboxExec(bytesWritten int32) int32 {
	return int32(C.ditshield_sandbox_exec(&s.inner, C.int32_t(bytesWritten)))
}

// SandboxWipe wipes ephemeral sandbox state.
func (s *Shield) SandboxWipe() int32 {
	return int32(C.ditshield_sandbox_wipe(&s.inner))
}

// SandboxClean returns true when the sandbox holds no residual state.
func (s *Shield) SandboxClean() bool {
	return C.ditshield_sandbox_clean(&s.inner) == 1
}

// HoneypotDiverted returns the count of requests diverted to the honeypot.
func (s *Shield) HoneypotDiverted() int32 {
	return int32(C.ditshield_honeypot_diverted(&s.inner))
}
