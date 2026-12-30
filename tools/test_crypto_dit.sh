#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIT_DIR="${DIT_DIR:-$ROOT/../Dit}"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

DITC="$DIT_DIR/build/ditc"
if [[ ! -x "$DITC" ]]; then
  echo "ERROR: ditc not found at $DITC" >&2
  exit 1
fi

SRC_DT="$ROOT/src/shield/ds_crypto.dt"
HARNESS_DT="$BUILD/crypto_dit_harness.dt"
HARNESS_LL="$BUILD/crypto_dit_harness.ll"
HARNESS_C="$BUILD/crypto_dit_harness.c"
BIN="$BUILD/test_crypto_dit"

# Combine pure-Dit crypto module (f80..f90) with test-only Vec accessor helpers (f91..f93).
{
  grep -vE '^\s*(#|$)' "$SRC_DT"
  printf 'f91 >i D#16\n'
  printf 'f92 iii>i S [ + ] + 0 #2 1 2 0\n'
  printf 'f93 ii>i g 0 1\n'
} > "$HARNESS_DT"

"$DITC" < "$HARNESS_DT" > "$HARNESS_LL"

cat > "$HARNESS_C" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int32_t dit_f80(int32_t x, int32_t n, int32_t, int32_t);
extern int32_t dit_f81(int32_t x, int32_t y, int32_t z, int32_t);
extern int32_t dit_f82(int32_t x, int32_t y, int32_t z, int32_t);
extern int32_t dit_f83(int32_t x, int32_t, int32_t, int32_t);
extern int32_t dit_f84(int32_t x, int32_t, int32_t, int32_t);
extern int32_t dit_f85(int32_t x, int32_t, int32_t, int32_t);
extern int32_t dit_f86(int32_t x, int32_t, int32_t, int32_t);
extern int32_t dit_f87(int32_t idx, int32_t, int32_t, int32_t);
extern int32_t dit_f88(int32_t state_h, int32_t block_h, int32_t, int32_t);
extern int32_t dit_f89(int32_t, int32_t, int32_t, int32_t);
extern int32_t dit_f90(int32_t a, int32_t b, int32_t, int32_t);
/* Test-harness-only Vec helpers */
extern int32_t dit_f91(int32_t, int32_t, int32_t, int32_t);
extern int32_t dit_f92(int32_t vec, int32_t idx, int32_t val, int32_t);
extern int32_t dit_f93(int32_t vec, int32_t idx, int32_t, int32_t);

static uint32_t ref_rotr(uint32_t x, uint32_t n) {
  n &= 31u;
  return n ? ((x >> n) | (x << (32u - n))) : x;
}

static uint32_t ref_ch(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ ((~x) & z);
}

static uint32_t ref_maj(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}

static uint32_t ref_S0(uint32_t x) {
  return ref_rotr(x, 2) ^ ref_rotr(x, 13) ^ ref_rotr(x, 22);
}

static uint32_t ref_S1(uint32_t x) {
  return ref_rotr(x, 6) ^ ref_rotr(x, 11) ^ ref_rotr(x, 25);
}

static uint32_t ref_s0(uint32_t x) {
  return ref_rotr(x, 7) ^ ref_rotr(x, 18) ^ (x >> 3);
}

static uint32_t ref_s1(uint32_t x) {
  return ref_rotr(x, 17) ^ ref_rotr(x, 19) ^ (x >> 10);
}

static void sha256_dit(const uint8_t *msg, size_t len, uint8_t out[32]) {
  int32_t state = dit_f89(0, 0, 0, 0);
  int32_t blk = dit_f91(0, 0, 0, 0);

  size_t total = ((len + 9 + 63) / 64) * 64;
  uint8_t *padded = (uint8_t *)calloc(total, 1);
  if (!padded) {
    fprintf(stderr, "oom\n");
    exit(1);
  }
  if (len) memcpy(padded, msg, len);
  padded[len] = 0x80;
  uint64_t bitlen = (uint64_t)len * 8u;
  for (int i = 0; i < 8; i++) {
    padded[total - 1 - i] = (uint8_t)(bitlen >> (8 * i));
  }

  for (size_t off = 0; off < total; off += 64) {
    for (int i = 0; i < 16; i++) {
      uint32_t w = ((uint32_t)padded[off + i * 4] << 24) |
                   ((uint32_t)padded[off + i * 4 + 1] << 16) |
                   ((uint32_t)padded[off + i * 4 + 2] << 8) |
                   ((uint32_t)padded[off + i * 4 + 3]);
      dit_f92(blk, i, (int32_t)w, 0);
    }
    dit_f88(state, blk, 0, 0);
  }

  for (int i = 0; i < 8; i++) {
    uint32_t w = (uint32_t)dit_f93(state, i, 0, 0);
    out[i * 4]     = (uint8_t)(w >> 24);
    out[i * 4 + 1] = (uint8_t)(w >> 16);
    out[i * 4 + 2] = (uint8_t)(w >> 8);
    out[i * 4 + 3] = (uint8_t)(w);
  }
  free(padded);
}

static void hmac_sha256_dit(const uint8_t *key, size_t klen,
                            const uint8_t *msg, size_t mlen,
                            uint8_t out[32]) {
  uint8_t kblock[64];
  memset(kblock, 0, sizeof(kblock));
  if (klen > 64) {
    sha256_dit(key, klen, kblock);
  } else if (klen) {
    memcpy(kblock, key, klen);
  }

  uint8_t *inner = (uint8_t *)malloc(64 + mlen);
  uint8_t outer[64 + 32];
  if (!inner) {
    fprintf(stderr, "oom\n");
    exit(1);
  }
  for (int i = 0; i < 64; i++) {
    inner[i] = kblock[i] ^ 0x36;
    outer[i] = kblock[i] ^ 0x5c;
  }
  if (mlen) memcpy(inner + 64, msg, mlen);
  sha256_dit(inner, 64 + mlen, outer + 64);
  sha256_dit(outer, sizeof(outer), out);
  free(inner);
}

static void to_hex(const uint8_t in[32], char out[65]) {
  static const char *hex = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    out[i * 2]     = hex[in[i] >> 4];
    out[i * 2 + 1] = hex[in[i] & 0x0f];
  }
  out[64] = '\0';
}

static int checks = 0;
static int fails = 0;

static void check_u32(const char *name, uint32_t got, uint32_t exp) {
  checks++;
  if (got != exp) {
    fails++;
    fprintf(stderr, "FAIL %s: got=0x%08x exp=0x%08x\n", name, got, exp);
  }
}

static void check_hex(const char *name, const uint8_t digest[32], const char *exp) {
  char got[65];
  to_hex(digest, got);
  checks++;
  if (strcmp(got, exp) != 0) {
    fails++;
    fprintf(stderr, "FAIL %s:\n  got=%s\n  exp=%s\n", name, got, exp);
  }
}

int main(void) {
  /* 1. Primitive checks */
  const uint32_t xs[] = {0x00000000u, 0xffffffffu, 0x80000001u, 0x6a09e667u, 0xdeadbeefu};
  const int ns[] = {0, 1, 2, 7, 13, 17, 22, 25, 31};
  for (size_t i = 0; i < sizeof(xs) / sizeof(xs[0]); i++) {
    uint32_t x = xs[i];
    for (size_t j = 0; j < sizeof(ns) / sizeof(ns[0]); j++) {
      check_u32("rotr32", (uint32_t)dit_f80((int32_t)x, ns[j], 0, 0), ref_rotr(x, (uint32_t)ns[j]));
    }
    check_u32("Sigma0", (uint32_t)dit_f83((int32_t)x, 0, 0, 0), ref_S0(x));
    check_u32("Sigma1", (uint32_t)dit_f84((int32_t)x, 0, 0, 0), ref_S1(x));
    check_u32("sigma0", (uint32_t)dit_f85((int32_t)x, 0, 0, 0), ref_s0(x));
    check_u32("sigma1", (uint32_t)dit_f86((int32_t)x, 0, 0, 0), ref_s1(x));
  }
  check_u32("Ch1", (uint32_t)dit_f81((int32_t)0x510e527fu, (int32_t)0x9b05688cu, (int32_t)0x1f83d9abu, 0),
            ref_ch(0x510e527fu, 0x9b05688cu, 0x1f83d9abu));
  check_u32("Ch2", (uint32_t)dit_f81((int32_t)0xf0f00f0fu, (int32_t)0xaaaaaaaaU, (int32_t)0x55555555u, 0),
            ref_ch(0xf0f00f0fu, 0xaaaaaaaau, 0x55555555u));
  check_u32("Maj1", (uint32_t)dit_f82((int32_t)0x6a09e667u, (int32_t)0xbb67ae85u, (int32_t)0x3c6ef372u, 0),
            ref_maj(0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u));
  check_u32("K[0]",  (uint32_t)dit_f87(0, 0, 0, 0),  0x428a2f98u);
  check_u32("K[1]",  (uint32_t)dit_f87(1, 0, 0, 0),  0x71374491u);
  check_u32("K[31]", (uint32_t)dit_f87(31, 0, 0, 0), 0x14292967u);
  check_u32("K[62]", (uint32_t)dit_f87(62, 0, 0, 0), 0xbef9a3f7u);
  check_u32("K[63]", (uint32_t)dit_f87(63, 0, 0, 0), 0xc67178f2u);
  check_u32("ct_eq_same", (uint32_t)dit_f90((int32_t)0xdeadbeefu, (int32_t)0xdeadbeefu, 0, 0), 0u);
  check_u32("ct_eq_diff", (uint32_t)(dit_f90((int32_t)0xdeadbeefu, (int32_t)0xdeadbeeeu, 0, 0) != 0), 1u);

  /* 2. FIPS 180-4 SHA-256 vectors */
  uint8_t digest[32];
  sha256_dit((const uint8_t *)"", 0, digest);
  check_hex("SHA256(\"\")", digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

  sha256_dit((const uint8_t *)"abc", 3, digest);
  check_hex("SHA256(\"abc\")", digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  const char *msg448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  sha256_dit((const uint8_t *)msg448, strlen(msg448), digest);
  check_hex("SHA256(448-bit)", digest,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

  /* 3. RFC 4231 HMAC-SHA256 Case 2 ("Jefe") */
  const char *key2 = "Jefe";
  const char *data2 = "what do ya want for nothing?";
  hmac_sha256_dit((const uint8_t *)key2, strlen(key2),
                  (const uint8_t *)data2, strlen(data2), digest);
  check_hex("RFC4231-Case2-HMAC-SHA256", digest,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

  if (fails) {
    fprintf(stderr, "FAIL: %d/%d checks failed\n", fails, checks);
    return 1;
  }
  printf("ok: %d/%d pure-Dit FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 checks passed\n", checks, checks);
  return 0;
}
EOF

clang -O1 -Wno-override-module "$HARNESS_LL" "$HARNESS_C" -o "$BIN"
"$BIN"
