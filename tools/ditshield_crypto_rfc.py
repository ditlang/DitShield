#!/usr/bin/env python3
"""Zero-dependency clean-room FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256,
and RFC 5869 HKDF-SHA256 reference and test-vector verification suite.

Core SHA-256 compression is implemented directly in pure Python from the
mathematical definition (square/cube roots of primes for IV and round constants)
and cross-checked against Python's stdlib hashlib/hmac.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import struct
import sys

MASK32 = 0xFFFFFFFF


def _first_n_primes(count: int) -> list[int]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        limit = math.isqrt(candidate)
        is_prime = True
        for p in primes:
            if p > limit:
                break
            if candidate % p == 0:
                is_prime = False
                break
        if is_prime:
            primes.append(candidate)
        candidate += 1
    return primes


def _derive_sha256_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    primes = _first_n_primes(64)
    # Use high-precision integer root extraction to avoid float rounding issues.
    scale_sq = 1 << 64
    iv = tuple(
        ((math.isqrt(p * scale_sq) - math.isqrt(p) * (1 << 32)) & MASK32)
        for p in primes[:8]
    )
    # Integer floor of frac(p^(1/3)) * 2^32 via binary search on (n * 2^32 + f)^3 <= p * 2^96.
    scale_cb = 1 << 96
    k_vals: list[int] = []
    for p in primes:
        target = p * scale_cb
        lo, hi = 0, (1 << 40)
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if mid * mid * mid <= target:
                lo = mid
            else:
                hi = mid
        k_vals.append(lo & MASK32)
    return iv, tuple(k_vals)


_IV, _K = _derive_sha256_constants()


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _ch(x: int, y: int, z: int) -> int:
    return (x & y) ^ ((~x & MASK32) & z)


def _maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x: int) -> int:
    return _rotr32(x, 2) ^ _rotr32(x, 13) ^ _rotr32(x, 22)


def _big_sigma1(x: int) -> int:
    return _rotr32(x, 6) ^ _rotr32(x, 11) ^ _rotr32(x, 25)


def _small_sigma0(x: int) -> int:
    return _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)


def _small_sigma1(x: int) -> int:
    return _rotr32(x, 17) ^ _rotr32(x, 19) ^ (x >> 10)


def sha256(data: bytes) -> bytes:
    """Compute SHA-256 digest of data using 64-round compression."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))

    h0, h1, h2, h3, h4, h5, h6, h7 = _IV

    for offset in range(0, len(padded), 64):
        w = list(struct.unpack_from(">16I", padded, offset))
        for i in range(16, 64):
            s0 = _small_sigma0(w[i - 15])
            s1 = _small_sigma1(w[i - 2])
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)

        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7

        for i in range(64):
            t1 = (h + _big_sigma1(e) + _ch(e, f, g) + _K[i] + w[i]) & MASK32
            t2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK32
            h = g
            g = f
            f = e
            e = (d + t1) & MASK32
            d = c
            c = b
            b = a
            a = (t1 + t2) & MASK32

        h0 = (h0 + a) & MASK32
        h1 = (h1 + b) & MASK32
        h2 = (h2 + c) & MASK32
        h3 = (h3 + d) & MASK32
        h4 = (h4 + e) & MASK32
        h5 = (h5 + f) & MASK32
        h6 = (h6 + g) & MASK32
        h7 = (h7 + h) & MASK32

    return struct.pack(">8I", h0, h1, h2, h3, h4, h5, h6, h7)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Compute RFC 2104 HMAC-SHA256 using our clean-room sha256."""
    block_size = 64
    if len(key) > block_size:
        key = sha256(key)
    key_block = key + bytes(block_size - len(key))
    inner_pad = bytes(b ^ 0x36 for b in key_block)
    outer_pad = bytes(b ^ 0x5C for b in key_block)
    return sha256(outer_pad + sha256(inner_pad + message))


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract with SHA-256."""
    if not salt:
        salt = bytes(32)
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand with SHA-256."""
    if length < 0 or length > 255 * 32:
        raise ValueError(f"invalid HKDF output length: {length}")
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac_sha256(prk, prev + info + bytes([counter]))
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """TLS 1.3 (RFC 8446 Section 7.1) HKDF-Expand-Label helper."""
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = (
        struct.pack(">H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return hkdf_expand(secret, hkdf_label, length)


def _check(name: str, actual: bytes, expected_hex: str, stdlib: bytes) -> bool:
    actual_hex = actual.hex()
    stdlib_hex = stdlib.hex()
    if actual_hex != expected_hex:
        print(f"[fail] {name}: got {actual_hex}, expected {expected_hex}")
        return False
    if actual_hex != stdlib_hex:
        print(f"[fail] {name}: clean-room {actual_hex} != stdlib {stdlib_hex}")
        return False
    print(f"[ok] {name}: {actual_hex}")
    return True


def run_vectors() -> int:
    passed = True

    # 1. FIPS 180-4 SHA-256 known-answer tests
    sha_vectors = [
        (
            "FIPS 180-4 SHA-256 empty",
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "FIPS 180-4 SHA-256 'abc'",
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "FIPS 180-4 SHA-256 448-bit multi-block",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ]
    for name, msg, expected in sha_vectors:
        passed &= _check(name, sha256(msg), expected, hashlib.sha256(msg).digest())

    # 2. RFC 4231 HMAC-SHA256 Test Cases 1, 2, 3
    hmac_vectors = [
        (
            "RFC 4231 HMAC-SHA256 TC1",
            bytes.fromhex("0b" * 20),
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            "RFC 4231 HMAC-SHA256 TC2 (Jefe)",
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            "RFC 4231 HMAC-SHA256 TC3",
            bytes.fromhex("aa" * 20),
            bytes.fromhex("dd" * 50),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
    ]
    for name, key, data, expected in hmac_vectors:
        stdlib_mac = hmac.new(key, data, hashlib.sha256).digest()
        passed &= _check(name, hmac_sha256(key, data), expected, stdlib_mac)

    # 3. RFC 5869 / TLS 1.3 RFC 8448-style HKDF-Extract & HKDF-Expand sanity check
    zero_32 = bytes(32)
    early_secret = hkdf_extract(zero_32, zero_32)
    stdlib_early = hmac.new(zero_32, zero_32, hashlib.sha256).digest()
    passed &= _check(
        "TLS 1.3 RFC 8448 early secret (HKDF-Extract)",
        early_secret,
        "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
        stdlib_early,
    )

    empty_hash = sha256(b"")
    derived = hkdf_expand_label(early_secret, "derived", empty_hash, 32)
    expected_label_input = (
        struct.pack(">H", 32)
        + bytes([len(b"tls13 derived")])
        + b"tls13 derived"
        + bytes([len(empty_hash)])
        + empty_hash
        + b"\x01"
    )
    stdlib_derived = hmac.new(early_secret, expected_label_input, hashlib.sha256).digest()
    passed &= _check(
        "TLS 1.3 RFC 8448 HKDF-Expand-Label ('derived')",
        derived,
        "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba",
        stdlib_derived,
    )

    # 4. General HKDF-Expand multi-block sanity check (length > 32)
    prk = hkdf_extract(b"ditshield-salt", b"ditshield-ikm")
    okm = hkdf_expand(prk, b"ditshield-context", 48)
    t1 = hmac.new(prk, b"ditshield-context\x01", hashlib.sha256).digest()
    t2 = hmac.new(prk, t1 + b"ditshield-context\x02", hashlib.sha256).digest()
    stdlib_okm = (t1 + t2)[:48]
    passed &= _check(
        "RFC 5869 HKDF-Expand multi-block (48 bytes)",
        okm,
        stdlib_okm.hex(),
        stdlib_okm,
    )

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(run_vectors())
