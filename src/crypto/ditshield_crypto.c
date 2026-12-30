#include "ditshield_crypto.h"

/* FIPS 180-4 SHA-256 initial hash values. */
static const uint32_t DS_SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

/* FIPS 180-4 SHA-256 round constants. */
static const uint32_t DS_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t ds_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t ds_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void ds_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void ds_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

static void ds_copy_bytes(uint8_t *dst, const uint8_t *src, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        dst[i] = src[i];
    }
}

void ds_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

int ds_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0u) {
        return 1;
    }
    if (!a || !b) {
        return 0;
    }
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    /* Branchless map: diff == 0 -> 1, diff != 0 -> 0. */
    return (int)((((uint32_t)diff - 1u) >> 31) & 1u);
}

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t  block[DS_SHA256_BLOCK_SIZE];
    size_t   block_len;
} ds_sha256_ctx;

static void ds_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0u; i < 16u; ++i) {
        w[i] = ds_load_be32(block + (i * 4u));
    }
    for (size_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = ds_rotr32(w[i - 15u], 7u) ^ ds_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = ds_rotr32(w[i - 2u], 17u) ^ ds_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = ds_rotr32(e, 6u) ^ ds_rotr32(e, 11u) ^ ds_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + DS_SHA256_K[i] + w[i];
        uint32_t S0 = ds_rotr32(a, 2u) ^ ds_rotr32(a, 13u) ^ ds_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    ds_zeroize(w, sizeof(w));
}

static void ds_sha256_init(ds_sha256_ctx *ctx) {
    for (size_t i = 0u; i < 8u; ++i) {
        ctx->state[i] = DS_SHA256_IV[i];
    }
    ctx->bit_len = 0u;
    ctx->block_len = 0u;
}

static void ds_sha256_update(ds_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0u) {
        return;
    }
    ctx->bit_len += (uint64_t)len * 8u;

    size_t offset = 0u;
    if (ctx->block_len > 0u) {
        size_t need = DS_SHA256_BLOCK_SIZE - ctx->block_len;
        size_t take = (len < need) ? len : need;
        ds_copy_bytes(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == DS_SHA256_BLOCK_SIZE) {
            ds_sha256_compress(ctx->state, ctx->block);
            ctx->block_len = 0u;
        }
    }

    while (offset + DS_SHA256_BLOCK_SIZE <= len) {
        ds_sha256_compress(ctx->state, data + offset);
        offset += DS_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        size_t rem = len - offset;
        ds_copy_bytes(ctx->block, data + offset, rem);
        ctx->block_len = rem;
    }
}

static void ds_sha256_final(ds_sha256_ctx *ctx, uint8_t out[DS_SHA256_DIGEST_SIZE]) {
    ctx->block[ctx->block_len++] = 0x80u;
    if (ctx->block_len > 56u) {
        while (ctx->block_len < DS_SHA256_BLOCK_SIZE) {
            ctx->block[ctx->block_len++] = 0x00u;
        }
        ds_sha256_compress(ctx->state, ctx->block);
        ctx->block_len = 0u;
    }
    while (ctx->block_len < 56u) {
        ctx->block[ctx->block_len++] = 0x00u;
    }
    ds_store_be64(ctx->block + 56u, ctx->bit_len);
    ds_sha256_compress(ctx->state, ctx->block);

    for (size_t i = 0u; i < 8u; ++i) {
        ds_store_be32(out + (i * 4u), ctx->state[i]);
    }
    ds_zeroize(ctx, sizeof(*ctx));
}

void ds_sha256(const uint8_t *data, size_t len, uint8_t out[DS_SHA256_DIGEST_SIZE]) {
    ds_sha256_ctx ctx;
    ds_sha256_init(&ctx);
    ds_sha256_update(&ctx, data, len);
    ds_sha256_final(&ctx, out);
}

typedef struct {
    ds_sha256_ctx inner;
    uint8_t opad[DS_SHA256_BLOCK_SIZE];
} ds_hmac_ctx;

static void ds_hmac_init(ds_hmac_ctx *ctx, const uint8_t *key, size_t key_len) {
    uint8_t key_block[DS_SHA256_BLOCK_SIZE];
    uint8_t ipad[DS_SHA256_BLOCK_SIZE];

    for (size_t i = 0u; i < DS_SHA256_BLOCK_SIZE; ++i) {
        key_block[i] = 0u;
    }

    if (key && key_len > 0u) {
        if (key_len > DS_SHA256_BLOCK_SIZE) {
            ds_sha256(key, key_len, key_block);
        } else {
            ds_copy_bytes(key_block, key, key_len);
        }
    }

    for (size_t i = 0u; i < DS_SHA256_BLOCK_SIZE; ++i) {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(key_block[i] ^ 0x5cu);
    }

    ds_sha256_init(&ctx->inner);
    ds_sha256_update(&ctx->inner, ipad, DS_SHA256_BLOCK_SIZE);

    ds_zeroize(key_block, sizeof(key_block));
    ds_zeroize(ipad, sizeof(ipad));
}

static void ds_hmac_update(ds_hmac_ctx *ctx, const uint8_t *data, size_t len) {
    ds_sha256_update(&ctx->inner, data, len);
}

static void ds_hmac_final(ds_hmac_ctx *ctx, uint8_t out[DS_SHA256_DIGEST_SIZE]) {
    uint8_t inner_digest[DS_SHA256_DIGEST_SIZE];
    ds_sha256_final(&ctx->inner, inner_digest);

    ds_sha256_ctx outer;
    ds_sha256_init(&outer);
    ds_sha256_update(&outer, ctx->opad, DS_SHA256_BLOCK_SIZE);
    ds_sha256_update(&outer, inner_digest, DS_SHA256_DIGEST_SIZE);
    ds_sha256_final(&outer, out);

    ds_zeroize(inner_digest, sizeof(inner_digest));
    ds_zeroize(ctx, sizeof(*ctx));
}

void ds_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *msg, size_t msg_len,
                    uint8_t out[DS_SHA256_DIGEST_SIZE]) {
    ds_hmac_ctx ctx;
    ds_hmac_init(&ctx, key, key_len);
    ds_hmac_update(&ctx, msg, msg_len);
    ds_hmac_final(&ctx, out);
}

int ds_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                   const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *info, size_t info_len,
                   uint8_t *okm, size_t okm_len) {
    if (okm_len > 255u * DS_SHA256_DIGEST_SIZE) {
        return -1;
    }
    if (okm_len > 0u && !okm) {
        return -1;
    }
    if (ikm_len > 0u && !ikm) {
        return -1;
    }
    if (info_len > 0u && !info) {
        return -1;
    }
    if (okm_len == 0u) {
        return 0;
    }

    uint8_t zero_salt[DS_SHA256_DIGEST_SIZE];
    for (size_t i = 0u; i < DS_SHA256_DIGEST_SIZE; ++i) {
        zero_salt[i] = 0u;
    }

    const uint8_t *eff_salt = (salt && salt_len > 0u) ? salt : zero_salt;
    size_t eff_salt_len = (salt && salt_len > 0u) ? salt_len : DS_SHA256_DIGEST_SIZE;

    uint8_t prk[DS_SHA256_DIGEST_SIZE];
    ds_hmac_sha256(eff_salt, eff_salt_len, ikm, ikm_len, prk);

    uint8_t t[DS_SHA256_DIGEST_SIZE];
    size_t t_len = 0u;
    size_t written = 0u;
    uint8_t counter = 1u;

    while (written < okm_len) {
        ds_hmac_ctx hctx;
        ds_hmac_init(&hctx, prk, DS_SHA256_DIGEST_SIZE);
        if (t_len > 0u) {
            ds_hmac_update(&hctx, t, t_len);
        }
        if (info_len > 0u) {
            ds_hmac_update(&hctx, info, info_len);
        }
        ds_hmac_update(&hctx, &counter, 1u);
        ds_hmac_final(&hctx, t);
        t_len = DS_SHA256_DIGEST_SIZE;

        size_t need = okm_len - written;
        size_t take = (need < DS_SHA256_DIGEST_SIZE) ? need : DS_SHA256_DIGEST_SIZE;
        ds_copy_bytes(okm + written, t, take);
        written += take;
        counter++;
    }

    ds_zeroize(prk, sizeof(prk));
    ds_zeroize(t, sizeof(t));
    return 0;
}
