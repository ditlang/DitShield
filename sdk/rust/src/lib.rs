//! Embeddable Rust SDK for the compiled pure-Dit DitShield microkernel.

extern "C" {
    fn dit_f1(syscall_id: i32, ring_mode: i32, cap_mask: i32) -> i32;
    fn dit_f2(port: i32, allow_mask: i32) -> i32;
    fn dit_f3(req_count: i32, max_per_window: i32) -> i32;
    fn dit_f11(bad_ecall: i32, port_probes: i32, net_burst: i32, fails: i32) -> i32;
    fn dit_f12(score: i32, warn_thresh: i32, block_thresh: i32) -> i32;
    fn dit_f14(prev_score: i32, new_score: i32) -> i32;
    fn dit_f20(max_traps: i32) -> i32;
    fn dit_f21(hp: i32, attacker_sig: i32) -> i32;
    fn dit_f23(hp: i32) -> i32;
    fn dit_f24(hp: i32) -> i32;
    fn dit_f40(seed: i32) -> i32;
    fn dit_f41(decoy: i32, session_id: i32) -> i32;
    fn dit_f42(decoy: i32) -> i32;
    fn dit_f43(decoy: i32) -> i32;
    fn dit_f44(decoy: i32) -> i32;
    fn dit_f50(max_reqs: i32) -> i32;
    fn dit_f51(sb: i32, bytes_written: i32) -> i32;
    fn dit_f52(sb: i32) -> i32;
    fn dit_f53(sb: i32) -> i32;
    fn dit_f61(declared_eff: i32, allowed_eff: i32) -> i32;
    fn dit_f62(code_kb: i32, ram_kb: i32, limit_kb: i32) -> i32;
    fn dit_f63(crc_actual: i32, crc_expected: i32) -> i32;
    fn dit_f64(magic: i32, eff_ok: i32, mem_ok: i32, crc_ok: i32) -> i32;
}

pub const EFF_IO: i32 = 1;
pub const EFF_FS: i32 = 2;
pub const EFF_TIME: i32 = 4;
pub const EFF_NET: i32 = 8;
pub const DITP_MAGIC: i32 = 1145656400; // 'DITP' BE (0x44495450)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Honeypot,
    Drop,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub warn_thresh: i32,
    pub block_thresh: i32,
    pub max_rate_per_window: i32,
    pub max_traps: i32,
    pub max_reqs_per_sandbox: i32,
    pub port_allow_mask: i32,
    pub allowed_effects: i32,
    pub mem_limit_kb: i32,
    pub decoy_seed: i32,
    pub enable_honeypot: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            warn_thresh: 40,
            block_thresh: 85,
            max_rate_per_window: 100,
            max_traps: 16,
            max_reqs_per_sandbox: 1,
            port_allow_mask: 1,
            allowed_effects: EFF_IO | EFF_NET,
            mem_limit_kb: 64,
            decoy_seed: 42,
            enable_honeypot: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub syscall_id: i32,
    pub ring_mode: i32,
    pub cap_mask: i32,
    pub port: i32,
    pub req_count: i32,
    pub bad_ecall: i32,
    pub port_probes: i32,
    pub net_burst: i32,
    pub auth_fails: i32,
    pub session_id: i32,
    pub attacker_sig: i32,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            syscall_id: 10,
            ring_mode: 0,
            cap_mask: 1,
            port: 443,
            req_count: 1,
            bad_ecall: 0,
            port_probes: 0,
            net_burst: 0,
            auth_fails: 0,
            session_id: 0,
            attacker_sig: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldResult {
    pub verdict: Verdict,
    pub score: i32,
    pub decoy_status: i32,
    pub decoy_tarpit_ms: i32,
    pub decoy_template: i32,
}

pub struct DitShield {
    pub config: Config,
    hp: i32,
    decoy: i32,
    sandbox: i32,
    last_score: i32,
}

impl DitShield {
    pub fn new(config: Config) -> Self {
        unsafe {
            let hp = dit_f20(config.max_traps);
            let decoy = dit_f40(config.decoy_seed);
            let sandbox = dit_f50(config.max_reqs_per_sandbox);
            Self {
                config,
                hp,
                decoy,
                sandbox,
                last_score: 0,
            }
        }
    }

    pub fn check_api(&mut self, req: &Request) -> ShieldResult {
        unsafe {
            let sc_ok = dit_f1(req.syscall_id, req.ring_mode, req.cap_mask);
            let port_ok = dit_f2(req.port, self.config.port_allow_mask);
            let rate_ok = dit_f3(req.req_count, self.config.max_rate_per_window);
            let score = dit_f11(req.bad_ecall, req.port_probes, req.net_burst, req.auth_fails);
            let cls = dit_f12(score, self.config.warn_thresh, self.config.block_thresh);
            self.last_score = dit_f14(self.last_score, score);

            if sc_ok == 0 || port_ok == 0 || rate_ok == 0 || cls == 2 {
                dit_f23(self.hp);
                return ShieldResult {
                    verdict: Verdict::Drop,
                    score,
                    decoy_status: 0,
                    decoy_tarpit_ms: 0,
                    decoy_template: 0,
                };
            }

            if cls == 1 {
                if !self.config.enable_honeypot {
                    dit_f23(self.hp);
                    return ShieldResult {
                        verdict: Verdict::Drop,
                        score,
                        decoy_status: 0,
                        decoy_tarpit_ms: 0,
                        decoy_template: 0,
                    };
                }
                dit_f21(self.hp, req.attacker_sig);
                dit_f41(self.decoy, req.session_id);
                return ShieldResult {
                    verdict: Verdict::Honeypot,
                    score,
                    decoy_status: dit_f42(self.decoy),
                    decoy_tarpit_ms: dit_f43(self.decoy),
                    decoy_template: dit_f44(self.decoy),
                };
            }

            ShieldResult {
                verdict: Verdict::Allow,
                score,
                decoy_status: 0,
                decoy_tarpit_ms: 0,
                decoy_template: 0,
            }
        }
    }

    pub fn check_package(
        &self,
        magic: i32,
        declared_eff: i32,
        code_kb: i32,
        ram_kb: i32,
        crc_actual: i32,
        crc_expected: i32,
    ) -> bool {
        unsafe {
            let eff_ok = dit_f61(declared_eff, self.config.allowed_effects);
            let mem_ok = dit_f62(code_kb, ram_kb, self.config.mem_limit_kb);
            let crc_ok = dit_f63(crc_actual, crc_expected);
            dit_f64(magic, eff_ok, mem_ok, crc_ok) == 1
        }
    }

    pub fn sandbox_exec(&mut self, bytes_written: i32) -> i32 {
        unsafe { dit_f51(self.sandbox, bytes_written) }
    }

    pub fn sandbox_wipe(&mut self) -> i32 {
        unsafe { dit_f52(self.sandbox) }
    }

    pub fn sandbox_clean(&self) -> bool {
        unsafe { dit_f53(self.sandbox) == 1 }
    }

    pub fn honeypot_diverted(&self) -> i32 {
        unsafe { dit_f24(self.hp) }
    }
}
