package main

import (
	"fmt"
	"os"

	ditshield "github.com/ditlang/DitShield/sdk/go"
)

func assert(cond bool, msg string) {
	if !cond {
		fmt.Fprintln(os.Stderr, "FAIL:", msg)
		os.Exit(1)
	}
}

func main() {
	cfg := ditshield.DefaultConfig()
	cfg.MaxRatePerWindow = 200
	s := ditshield.New(&cfg)

	r1 := s.CheckAPI(ditshield.Request{Port: 443, ReqCount: 5})
	assert(r1.Verdict == ditshield.Allow && r1.Score == 0, "normal API should ALLOW")
	fmt.Printf("[ok] normal API -> %s (score=%d)\n", r1.Verdict, r1.Score)

	r2 := s.CheckAPI(ditshield.Request{Port: 443, ReqCount: 12, PortProbes: 3, NetBurst: 2, AuthFails: 1, SessionID: 42, AttackerSig: 0xBEEF})
	assert(r2.Verdict == ditshield.Honeypot, "scan burst should HONEYPOT")
	fmt.Printf("[ok] scan burst -> %s (score=%d, fake=%d, tarpit=%dms, tpl=%d)\n",
		r2.Verdict, r2.Score, r2.DecoyStatus, r2.DecoyTarpitMS, r2.DecoyTemplate)

	r3 := s.CheckAPI(ditshield.Request{Port: 23, ReqCount: 1})
	assert(r3.Verdict == ditshield.Drop, "port 23 should DROP")
	fmt.Printf("[ok] port 23 -> %s\n", r3.Verdict)

	s.SandboxExec(128)
	s.SandboxWipe()
	assert(s.SandboxClean(), "sandbox should be clean after wipe")
	fmt.Println("[ok] ephemeral sandbox exec -> wipe -> clean")

	assert(s.CheckPackage(ditshield.DITPMagic, ditshield.EffIO, 8, 16, 123, 123), "IO pkg should pass")
	assert(!s.CheckPackage(ditshield.DITPMagic, ditshield.EffFS, 8, 16, 123, 123), "undeclared FS pkg should fail")
	fmt.Println("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)")

	fmt.Printf("ok: DitShield Go SDK example passed (honeypot_diverted=%d)\n", s.HoneypotDiverted())
}
