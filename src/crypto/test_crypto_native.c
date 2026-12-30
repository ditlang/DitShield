#include "ditshield_crypto.h"

#include <stdio.h>
#include <string.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(const char *hex, uint8_t *out, size_t max_out) {
    size_t n = strlen(hex);
    if ((n & 1u) != 0u || (n / 2u) > max_out) {
        return 0u;
    }
    for (size_t i = 0u; i < n / 2u; ++i) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            return 0u;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2u;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        printf("%02x", buf[i]);
    }
}

static int check_bytes(const char *name, const uint8_t *actual, size_t actual_len,
                       const char *expected_hex) {
    uint8_t expected[128];
    size_t expected_len = hex_decode(expected_hex, expected, sizeof(expected));
    if (expected_len != actual_len || !ds_ct_memeq(actual, expected, actual_len)) {
        printf("[fail] %s\n  got: ", name);
        print_hex(actual, actual_len);
        printf("\n  exp: %s\n", expected_hex);
        return 0;
    }
    printf("[ok] %s\n", name);
    return 1;
}

static int test_sha256(void) {
    int ok = 1;
    uint8_t out[DS_SHA256_DIGEST_SIZE];

    /* FIPS 180-4 empty string */
    ds_sha256((const uint8_t *)"", 0u, out);
    ok &= check_bytes("FIPS 180-4 SHA-256 ''", out, sizeof(out),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    /* FIPS 180-4 empty string with NULL pointer */
    ds_sha256(NULL, 0u, out);
    ok &= check_bytes("FIPS 180-4 SHA-256 NULL/0", out, sizeof(out),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    /* FIPS 180-4 "abc" */
    const uint8_t abc[] = "abc";
    ds_sha256(abc, 3u, out);
    ok &= check_bytes("FIPS 180-4 SHA-256 'abc'", out, sizeof(out),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    /* FIPS 180-4 448-bit multi-block (aligned with tools/ditshield_crypto_rfc.py) */
    const uint8_t multi[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    ds_sha256(multi, sizeof(multi) - 1u, out);
    ok &= check_bytes("FIPS 180-4 SHA-256 448-bit multi-block", out, sizeof(out),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    return ok;
}

static int test_hmac_sha256(void) {
    int ok = 1;
    uint8_t out[DS_SHA256_DIGEST_SIZE];

    /* RFC 4231 Test Case 1 */
    uint8_t key1[20];
    memset(key1, 0x0b, sizeof(key1));
    const uint8_t msg1[] = "Hi There";
    ds_hmac_sha256(key1, sizeof(key1), msg1, sizeof(msg1) - 1u, out);
    ok &= check_bytes("RFC 4231 HMAC-SHA256 TC1", out, sizeof(out),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    /* RFC 4231 Test Case 2 (Jefe) */
    const uint8_t key2[] = "Jefe";
    const uint8_t msg2[] = "what do ya want for nothing?";
    ds_hmac_sha256(key2, sizeof(key2) - 1u, msg2, sizeof(msg2) - 1u, out);
    ok &= check_bytes("RFC 4231 HMAC-SHA256 TC2 (Jefe)", out, sizeof(out),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    /* RFC 4231 Test Case 3 (aligned with tools/ditshield_crypto_rfc.py) */
    uint8_t key3[20];
    uint8_t msg3[50];
    memset(key3, 0xaa, sizeof(key3));
    memset(msg3, 0xdd, sizeof(msg3));
    ds_hmac_sha256(key3, sizeof(key3), msg3, sizeof(msg3), out);
    ok &= check_bytes("RFC 4231 HMAC-SHA256 TC3", out, sizeof(out),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");

    /* RFC 4231 Test Case 6 (key longer than 64-byte block size) */
    uint8_t key6[131];
    memset(key6, 0xaa, sizeof(key6));
    const uint8_t msg6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    ds_hmac_sha256(key6, sizeof(key6), msg6, sizeof(msg6) - 1u, out);
    ok &= check_bytes("RFC 4231 HMAC-SHA256 TC6 (>64B key)", out, sizeof(out),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    return ok;
}

static int test_hkdf_sha256(void) {
    int ok = 1;

    /* RFC 5869 Test Case 1 (SHA-256) */
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t okm[42];

    hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof(ikm));
    hex_decode("000102030405060708090a0b0c", salt, sizeof(salt));
    hex_decode("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));

    int rc = ds_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), okm, sizeof(okm));
    if (rc != 0) {
        printf("[fail] RFC 5869 HKDF-SHA256 TC1 returned %d\n", rc);
        ok = 0;
    } else {
        ok &= check_bytes("RFC 5869 HKDF-SHA256 TC1 (42B OKM)", okm, sizeof(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    /* RFC 5869 max length rejection */
    uint8_t dummy[1];
    if (ds_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info),
                       dummy, 255u * DS_SHA256_DIGEST_SIZE + 1u) != -1) {
        printf("[fail] HKDF-SHA256 did not reject oversized okm_len\n");
        ok = 0;
    } else {
        printf("[ok] HKDF-SHA256 rejects okm_len > 255*32\n");
    }

    /* Zero-length salt / empty info check (TLS 1.3 early secret vector from tools/ditshield_crypto_rfc.py) */
    uint8_t zero32[32];
    memset(zero32, 0, sizeof(zero32));
    uint8_t okm32[32];
    if (ds_hkdf_sha256(NULL, 0u, zero32, sizeof(zero32), NULL, 0u, okm32, sizeof(okm32)) != 0) {
        printf("[fail] HKDF-SHA256 NULL salt/info returned non-zero\n");
        ok = 0;
    } else {
        printf("[ok] HKDF-SHA256 NULL salt/info succeeds\n");
    }

    return ok;
}

static int test_ct_memeq_and_zeroize(void) {
    int ok = 1;
    const uint8_t a[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    const uint8_t b[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    uint8_t c[16]       = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,14};

    if (ds_ct_memeq(a, b, sizeof(a)) != 1) {
        printf("[fail] ds_ct_memeq equal\n");
        ok = 0;
    } else if (ds_ct_memeq(a, c, sizeof(a)) != 0) {
        printf("[fail] ds_ct_memeq differing\n");
        ok = 0;
    } else if (ds_ct_memeq(NULL, NULL, 0u) != 1) {
        printf("[fail] ds_ct_memeq zero-len\n");
        ok = 0;
    } else if (ds_ct_memeq(a, NULL, 1u) != 0) {
        printf("[fail] ds_ct_memeq null non-zero len\n");
        ok = 0;
    } else {
        printf("[ok] ds_ct_memeq\n");
    }

    uint8_t secret[32];
    memset(secret, 0x5a, sizeof(secret));
    ds_zeroize(secret, sizeof(secret));
    uint8_t zeros[32];
    memset(zeros, 0x00, sizeof(zeros));
    if (!ds_ct_memeq(secret, zeros, sizeof(secret))) {
        printf("[fail] ds_zeroize did not clear buffer\n");
        ok = 0;
    } else {
        printf("[ok] ds_zeroize\n");
    }

    return ok;
}

int main(void) {
    int ok = 1;
    ok &= test_sha256();
    ok &= test_hmac_sha256();
    ok &= test_hkdf_sha256();
    ok &= test_ct_memeq_and_zeroize();

    if (ok) {
        printf("ALL NATIVE CRYPTO TESTS PASSED\n");
        return 0;
    }
    printf("NATIVE CRYPTO TESTS FAILED\n");
    return 1;
}
