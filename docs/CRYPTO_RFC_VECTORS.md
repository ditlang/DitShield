# Cryptographic RFC Test Vector Specification

`tools/ditshield_crypto_rfc.py` provides a zero-dependency, clean-room Python 3 reference implementation and verification suite for:

- **FIPS 180-4 SHA-256** (64-round compression function; initial hash values and round constants derived from the fractional parts of the square roots of the first 8 primes and cube roots of the first 64 primes)
- **RFC 2104 HMAC-SHA256** (tested against RFC 4231 Test Cases 1, 2, and 3)
- **RFC 5869 HKDF-SHA256** and **TLS 1.3 (RFC 8446 / RFC 8448)** `HKDF-Expand-Label`

Every vector is checked against both the published expected hex digest and Python's standard library (`hashlib`/`hmac`).

## Why a Python Reference Today?

The current `ditc` compiler targets 32-bit signed `i32` arithmetic and does not yet expose native unsigned `u32` bitwise rotate or shift operators (`<<`, `>>`). Because SHA-256 requires exact 32-bit modular addition, logical right shifts, and right rotations (`ROTR`), these verified RFC vectors serve as the exact conformance target for future `DitShield` and `DitNet` pure-Dit or target-assembly implementations once `u32` bit-manipulation primitives land.

## Verified Vectors

Run the suite with:

```sh
python3 tools/ditshield_crypto_rfc.py
```

| Suite | Case | Status |
| --- | --- | --- |
| FIPS 180-4 SHA-256 | Empty string `""` | Verified |
| FIPS 180-4 SHA-256 | `"abc"` | Verified |
| FIPS 180-4 SHA-256 | 448-bit multi-block message | Verified |
| RFC 4231 HMAC-SHA256 | Test Case 1 (`0x0b * 20`, `"Hi There"`) | Verified |
| RFC 4231 HMAC-SHA256 | Test Case 2 (`"Jefe"`, `"what do ya want for nothing?"`) | Verified |
| RFC 4231 HMAC-SHA256 | Test Case 3 (`0xaa * 20`, `0xdd * 50`) | Verified |
| TLS 1.3 (RFC 8448) | Early Secret (`HKDF-Extract(0, 0)`) | Verified |
| TLS 1.3 (RFC 8448) | `HKDF-Expand-Label(early_secret, "derived", SHA-256(""), 32)` | Verified |
| RFC 5869 HKDF-Expand | Multi-block 48-byte expansion sanity check | Verified |

## Exit Contract

The script prints `[ok]` for each passing vector (or `[fail]` with actual vs. expected hex) and exits `0` if and only if every vector matches both the specification and `hashlib`/`hmac`.
