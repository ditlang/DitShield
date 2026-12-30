#!/usr/bin/env ruby
# frozen_string_literal: true

require_relative 'ditshield_sdk'

def must(cond, msg)
  return if cond

  warn "FAIL: #{msg}"
  exit 1
end

cfg = DitShieldSDK::Config.default
cfg.max_rate_per_window = 200
shield = DitShieldSDK::Shield.new(cfg)

r1 = shield.check_api(port: 443, req_count: 5)
must(r1.verdict == DitShieldSDK::ALLOW && r1.score.zero?, 'normal API should ALLOW')
puts "[ok] normal API -> #{r1.verdict_name} (score=#{r1.score})"

r2 = shield.check_api(port: 443, req_count: 12, port_probes: 3, net_burst: 2, auth_fails: 1, session_id: 42, attacker_sig: 0xBEEF)
must(r2.verdict == DitShieldSDK::HONEYPOT, 'scan burst should HONEYPOT')
puts "[ok] scan burst -> #{r2.verdict_name} (score=#{r2.score}, fake=#{r2.decoy_status}, tarpit=#{r2.decoy_tarpit_ms}ms, tpl=#{r2.decoy_template})"

r3 = shield.check_api(port: 23, req_count: 1)
must(r3.verdict == DitShieldSDK::DROP, 'port 23 should DROP')
puts "[ok] port 23 -> #{r3.verdict_name}"

shield.sandbox_exec(128)
shield.sandbox_wipe
must(shield.sandbox_clean?, 'sandbox should be clean after wipe')
puts '[ok] ephemeral sandbox exec -> wipe -> clean'

must(shield.check_package(DitShieldSDK::DITP_MAGIC, DitShieldSDK::EFF_IO, 8, 16, 123, 123), 'IO pkg should pass')
must(!shield.check_package(DitShieldSDK::DITP_MAGIC, DitShieldSDK::EFF_FS, 8, 16, 123, 123), 'undeclared FS pkg should fail')
puts '[ok] proof-carrying DITP gate (allow IO, block undeclared FS)'

puts "ok: DitShield Ruby SDK example passed (honeypot_diverted=#{shield.honeypot_diverted})"
