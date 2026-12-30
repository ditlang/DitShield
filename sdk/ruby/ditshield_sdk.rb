# frozen_string_literal: true

# DitShield Embeddable Ruby SDK (zero gem dependencies via stdlib Fiddle).
require 'fiddle'

module DitShieldSDK
  ALLOW = 0
  HONEYPOT = 1
  DROP = 2

  EFF_IO = 1
  EFF_FS = 2
  EFF_TIME = 4
  EFF_NET = 8
  DITP_MAGIC = 1_145_656_400 # 'DITP' BE (0x44495450)

  VERDICT_NAMES = { ALLOW => 'ALLOW', HONEYPOT => 'HONEYPOT', DROP => 'DROP' }.freeze

  Config = Struct.new(
    :warn_thresh, :block_thresh, :max_rate_per_window, :max_traps,
    :max_reqs_per_sandbox, :port_allow_mask, :allowed_effects,
    :mem_limit_kb, :decoy_seed, :enable_honeypot,
    keyword_init: true
  ) do
    def self.default
      new(
        warn_thresh: 40, block_thresh: 85, max_rate_per_window: 100,
        max_traps: 16, max_reqs_per_sandbox: 1, port_allow_mask: 1,
        allowed_effects: EFF_IO | EFF_NET, mem_limit_kb: 64,
        decoy_seed: 42, enable_honeypot: true
      )
    end
  end

  Result = Struct.new(:verdict, :verdict_name, :score, :decoy_status, :decoy_tarpit_ms, :decoy_template)

  class Shield
    attr_reader :config

    def initialize(config = Config.default, lib_path: nil)
      @config = config
      path = lib_path || ENV['DITSHIELD_LIB'] || File.expand_path('../../build/sdk/libditshield.so', __dir__)
      raise LoadError, "libditshield.so not found at #{path}. Run './ditshield sdk' first." unless File.exist?(path)

      @lib = Fiddle.dlopen(path)
      @fn = {}
      i = Fiddle::TYPE_INT
      {
        dit_f1: [i, i, i], dit_f2: [i, i], dit_f3: [i, i],
        dit_f11: [i, i, i, i], dit_f12: [i, i, i], dit_f14: [i, i],
        dit_f20: [i], dit_f21: [i, i], dit_f23: [i], dit_f24: [i],
        dit_f40: [i], dit_f41: [i, i], dit_f42: [i], dit_f43: [i], dit_f44: [i],
        dit_f50: [i], dit_f51: [i, i], dit_f52: [i], dit_f53: [i],
        dit_f61: [i, i], dit_f62: [i, i, i], dit_f63: [i, i], dit_f64: [i, i, i, i]
      }.each do |name, args|
        @fn[name] = Fiddle::Function.new(@lib[name.to_s], args, i)
      end

      @hp = @fn[:dit_f20].call(@config.max_traps)
      @decoy = @fn[:dit_f40].call(@config.decoy_seed)
      @sb = @fn[:dit_f50].call(@config.max_reqs_per_sandbox)
      @last_score = 0
    end

    def check_api(syscall_id: 10, ring_mode: 0, cap_mask: 1, port: 443, req_count: 1,
                  bad_ecall: 0, port_probes: 0, net_burst: 0, auth_fails: 0,
                  session_id: 0, attacker_sig: 0)
      sc_ok = @fn[:dit_f1].call(syscall_id, ring_mode, cap_mask)
      port_ok = @fn[:dit_f2].call(port, @config.port_allow_mask)
      rate_ok = @fn[:dit_f3].call(req_count, @config.max_rate_per_window)
      score = @fn[:dit_f11].call(bad_ecall, port_probes, net_burst, auth_fails)
      cls = @fn[:dit_f12].call(score, @config.warn_thresh, @config.block_thresh)
      @last_score = @fn[:dit_f14].call(@last_score, score)

      if sc_ok.zero? || port_ok.zero? || rate_ok.zero? || cls == 2
        @fn[:dit_f23].call(@hp)
        return Result.new(DROP, VERDICT_NAMES[DROP], score, 0, 0, 0)
      end

      if cls == 1
        unless @config.enable_honeypot
          @fn[:dit_f23].call(@hp)
          return Result.new(DROP, VERDICT_NAMES[DROP], score, 0, 0, 0)
        end
        @fn[:dit_f21].call(@hp, attacker_sig)
        @fn[:dit_f41].call(@decoy, session_id)
        return Result.new(
          HONEYPOT, VERDICT_NAMES[HONEYPOT], score,
          @fn[:dit_f42].call(@decoy),
          @fn[:dit_f43].call(@decoy),
          @fn[:dit_f44].call(@decoy)
        )
      end

      Result.new(ALLOW, VERDICT_NAMES[ALLOW], score, 0, 0, 0)
    end

    def check_package(magic, declared_eff, code_kb, ram_kb, crc_actual, crc_expected)
      eff_ok = @fn[:dit_f61].call(declared_eff, @config.allowed_effects)
      mem_ok = @fn[:dit_f62].call(code_kb, ram_kb, @config.mem_limit_kb)
      crc_ok = @fn[:dit_f63].call(crc_actual, crc_expected)
      @fn[:dit_f64].call(magic, eff_ok, mem_ok, crc_ok) == 1
    end

    def sandbox_exec(bytes_written) = @fn[:dit_f51].call(@sb, bytes_written)
    def sandbox_wipe = @fn[:dit_f52].call(@sb)
    def sandbox_clean? = @fn[:dit_f53].call(@sb) == 1
    def honeypot_diverted = @fn[:dit_f24].call(@hp)
  end
end
