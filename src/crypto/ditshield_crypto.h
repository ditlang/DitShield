#ifndef DITSHIELD_CRYPTO_H
#define DITSHIELD_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DS_SHA256_DIGEST_SIZE 32u
#define DS_SHA256_BLOCK_SIZE  64u

/**
 * Compute FIPS 180-4 SHA-256 digest of data[0..len-1] into out[0..31].
 * Safe when data == NULL and len == 0.
 */
void ds_sha256(const uint8_t *data, size_t len, uint8_t out[DS_SHA256_DIGEST_SIZE]);

/**
 * Compute RFC 2104 HMAC-SHA256 over msg[0..msg_len-1] with key[0..key_len-1]
 * into out[0..31]. Safe when pointer is NULL and corresponding length is 0.
 */
void ds_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *msg, size_t msg_len,
                    uint8_t out[DS_SHA256_DIGEST_SIZE]);

/**
 * Compute RFC 5869 HKDF-SHA256 (Extract + Expand).
 * If salt == NULL or salt_len == 0, a 32-byte all-zero salt is used.
 * Returns 0 on success, -1 on invalid arguments (e.g., okm_len > 255 * 32
 * or okm == NULL with okm_len > 0).
 */
int ds_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                   const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *info, size_t info_len,
                   uint8_t *okm, size_t okm_len);

/**
 * Constant-time equality comparison of a[0..len-1] and b[0..len-1].
 * Returns 1 if equal (including when len == 0), 0 otherwise.
 */
int ds_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * Securely wipe len bytes starting at ptr using volatile writes so the
 * compiler does not elide clearing of secret key material.
 */
void ds_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* DITSHIELD_CRYPTO_H */
