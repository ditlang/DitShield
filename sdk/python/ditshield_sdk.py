"""
DitShield Embeddable Python SDK v0.3.0 (zero external dependencies).

Loads the compiled pure-Dit shared library (build/sdk/libditshield.so) via ctypes
and exposes a clean, configurable API for FastAPI / Flask / Django / CLI servers.
"""

from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ALLOW = 0
HONEYPOT = 1
DROP = 2

EFF_IO = 1
EFF_FS = 2
EFF_TIME = 4
EFF_NET = 8
DITP_MAGIC = 1145656400  # 'DITP' BE (0x44495450)

VERDICT_NAMES = {ALLOW: "ALLOW", HONEYPOT: "HONEYPOT", DROP: "DROP"}


@dataclass
class DitShieldConfig:
    warn_thresh: int = 40
    block_thresh: int = 85
    max_rate_per_window: int = 100
    max_traps: int = 16
    max_reqs_per_sandbox: int = 1
    port_allow_mask: int = 1
    allowed_effects: int = EFF_IO | EFF_NET
    mem_limit_kb: int = 64
    decoy_seed: int = 42
    enable_honeypot: bool = True


@dataclass
class DitShieldResult:
    verdict: int
    verdict_name: str
    score: int
    decoy_status: int = 0
    decoy_tarpit_ms: int = 0
    decoy_template: int = 0


def _default_lib_path() -> Path:
    env = os.environ.get("DITSHIELD_LIB")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "build" / "sdk" / "libditshield.so"


class DitShield:
    def __init__(
        self,
        config: Optional[DitShieldConfig] = None,
        lib_path: Optional[str | Path] = None,
    ) -> None:
        self.config = config or DitShieldConfig()
        path = Path(lib_path) if lib_path else _default_lib_path()
        if not path.exists():
            raise FileNotFoundError(
                f"libditshield.so not found at {path}. Run './ditshield sdk' first."
            )
        self._lib = ctypes.CDLL(str(path))
        self._bind_symbols()
        self._hp = int(self._lib.dit_f20(self.config.max_traps))
        self._decoy = int(self._lib.dit_f40(self.config.decoy_seed))
        self._sb = int(self._lib.dit_f50(self.config.max_reqs_per_sandbox))
        self._last_score = 0

    def _bind_symbols(self) -> None:
        i32 = ctypes.c_int32
        specs = {
            "dit_f1": [i32, i32, i32],
            "dit_f2": [i32, i32],
            "dit_f3": [i32, i32],
            "dit_f11": [i32, i32, i32, i32],
            "dit_f12": [i32, i32, i32],
            "dit_f14": [i32, i32],
            "dit_f20": [i32],
            "dit_f21": [i32, i32],
            "dit_f23": [i32],
            "dit_f24": [i32],
            "dit_f40": [i32],
            "dit_f41": [i32, i32],
            "dit_f42": [i32],
            "dit_f43": [i32],
            "dit_f44": [i32],
            "dit_f50": [i32],
            "dit_f51": [i32, i32],
            "dit_f52": [i32],
            "dit_f53": [i32],
            "dit_f61": [i32, i32],
            "dit_f62": [i32, i32, i32],
            "dit_f63": [i32, i32],
            "dit_f64": [i32, i32, i32, i32],
        }
        for name, args in specs.items():
            fn = getattr(self._lib, name)
            fn.argtypes = args
            fn.restype = i32

    def check_api(
        self,
        *,
        syscall_id: int = 10,
        ring_mode: int = 0,
        cap_mask: int = 1,
        port: int = 443,
        req_count: int = 1,
        bad_ecall: int = 0,
        port_probes: int = 0,
        net_burst: int = 0,
        auth_fails: int = 0,
        session_id: int = 1,
        attacker_sig: int = 0,
    ) -> DitShieldResult:
        sc_ok = int(self._lib.dit_f1(syscall_id, ring_mode, cap_mask))
        port_ok = int(self._lib.dit_f2(port, self.config.port_allow_mask))
        rate_ok = int(self._lib.dit_f3(req_count, self.config.max_rate_per_window))
        score = int(self._lib.dit_f11(bad_ecall, port_probes, net_burst, auth_fails))
        cls = int(self._lib.dit_f12(score, self.config.warn_thresh, self.config.block_thresh))
        self._last_score = int(self._lib.dit_f14(self._last_score, score))

        if not sc_ok or not port_ok or not rate_ok or cls == 2:
            self._lib.dit_f23(self._hp)
            return DitShieldResult(DROP, VERDICT_NAMES[DROP], score)

        if cls == 1:
            if not self.config.enable_honeypot:
                self._lib.dit_f23(self._hp)
                return DitShieldResult(DROP, VERDICT_NAMES[DROP], score)
            self._lib.dit_f21(self._hp, attacker_sig)
            self._lib.dit_f41(self._decoy, session_id)
            return DitShieldResult(
                HONEYPOT,
                VERDICT_NAMES[HONEYPOT],
                score,
                decoy_status=int(self._lib.dit_f42(self._decoy)),
                decoy_tarpit_ms=int(self._lib.dit_f43(self._decoy)),
                decoy_template=int(self._lib.dit_f44(self._decoy)),
            )

        return DitShieldResult(ALLOW, VERDICT_NAMES[ALLOW], score)

    def check_package(
        self,
        *,
        magic: int = DITP_MAGIC,
        declared_eff: int,
        code_kb: int,
        ram_kb: int,
        crc_actual: int,
        crc_expected: int,
    ) -> bool:
        eff_ok = int(self._lib.dit_f61(declared_eff, self.config.allowed_effects))
        mem_ok = int(self._lib.dit_f62(code_kb, ram_kb, self.config.mem_limit_kb))
        crc_ok = int(self._lib.dit_f63(crc_actual, crc_expected))
        return int(self._lib.dit_f64(magic, eff_ok, mem_ok, crc_ok)) == 1

    def sandbox_exec(self, bytes_written: int = 0) -> bool:
        return int(self._lib.dit_f51(self._sb, bytes_written)) == 1

    def sandbox_wipe(self) -> int:
        return int(self._lib.dit_f52(self._sb))

    def sandbox_clean(self) -> bool:
        return int(self._lib.dit_f53(self._sb)) == 1

    def honeypot_diverted(self) -> int:
        return int(self._lib.dit_f24(self._hp))
