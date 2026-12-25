#include "crypto.h"
#include "stm32f4xx_hal.h"
#include "uECC.h"

#include <string.h>

/*---------------------------------------------------------------------------
 * Non-elidable secret wipe (resists dead-store elimination at -O1/-O2/-Os)
 *---------------------------------------------------------------------------*/
__attribute__((noinline))
void crypto_memzero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
    __asm__ volatile("" : : "r"(ptr) : "memory");
}

/*---------------------------------------------------------------------------
 * SHA-256 (FIPS 180-4)
 *---------------------------------------------------------------------------*/
static const uint32_t sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(crypto_sha256_ctx_t *ctx, uint8_t const data[64])
{
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24)     |
               ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8)  |
               ((uint32_t)data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19)  ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + sha256_k[i] + m[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void crypto_sha256_init(crypto_sha256_ctx_t *ctx)
{
    ctx->datalen = 0U;
    ctx->bitlen  = 0U;
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

void crypto_sha256_update(crypto_sha256_ctx_t *ctx, uint8_t const *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64U) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512U;
            ctx->datalen = 0U;
        }
    }
}

void crypto_sha256_final(crypto_sha256_ctx_t *ctx, uint8_t out[CRYPTO_SHA256_SIZE])
{
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80U;
    if (i > 56U) {
        while (i < 64U) {
            ctx->data[i++] = 0x00U;
        }
        sha256_transform(ctx, ctx->data);
        i = 0U;
    }
    while (i < 56U) {
        ctx->data[i++] = 0x00U;
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8U;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFFU);
    }
    sha256_transform(ctx, ctx->data);

    for (int j = 0; j < 8; ++j) {
        out[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        out[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        out[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        out[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xFFU);
    }
}

void crypto_sha256(uint8_t const *data, size_t len, uint8_t out[CRYPTO_SHA256_SIZE])
{
    crypto_sha256_ctx_t ctx;
    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, data, len);
    crypto_sha256_final(&ctx, out);
    crypto_memzero(&ctx, sizeof(ctx));
}

void crypto_hmac_sha256(uint8_t const *key, size_t key_len,
                        uint8_t const *msg, size_t msg_len,
                        uint8_t out[CRYPTO_SHA256_SIZE])
{
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[CRYPTO_SHA256_SIZE];

    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64U) {
        crypto_sha256(key, key_len, k_pad);
    } else {
        memcpy(k_pad, key, key_len);
    }

    for (size_t i = 0; i < 64U; ++i) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
    }

    crypto_sha256_ctx_t ctx;
    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, ipad, sizeof(ipad));
    crypto_sha256_update(&ctx, msg, msg_len);
    crypto_sha256_final(&ctx, inner);

    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, opad, sizeof(opad));
    crypto_sha256_update(&ctx, inner, sizeof(inner));
    crypto_sha256_final(&ctx, out);

    crypto_memzero(k_pad, sizeof(k_pad));
    crypto_memzero(ipad, sizeof(ipad));
    crypto_memzero(opad, sizeof(opad));
    crypto_memzero(inner, sizeof(inner));
    crypto_memzero(&ctx, sizeof(ctx));
}

/*---------------------------------------------------------------------------
 * AES-128 (FIPS 197, compact table implementation)
 *---------------------------------------------------------------------------*/
static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rsbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t aes_rcon[11] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static inline uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1U) * 0x1bU));
}

static inline uint8_t gf_mul(uint8_t x, uint8_t y)
{
    uint8_t r = 0U;
    for (int i = 0; i < 8; ++i) {
        if (y & 1U) {
            r ^= x;
        }
        x = xtime(x);
        y >>= 1;
    }
    return r;
}

static void aes_key_expansion(uint8_t const key[16], uint8_t rk[176])
{
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; ++i) {
        uint8_t temp[4];
        memcpy(temp, &rk[(i - 1) * 4], 4);
        if ((i % 4) == 0) {
            uint8_t t = temp[0];
            temp[0] = (uint8_t)(aes_sbox[temp[1]] ^ aes_rcon[i / 4]);
            temp[1] = aes_sbox[temp[2]];
            temp[2] = aes_sbox[temp[3]];
            temp[3] = aes_sbox[t];
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = (uint8_t)(rk[(i - 4) * 4 + j] ^ temp[j]);
        }
    }
}

static void aes_add_round_key(uint8_t s[16], uint8_t const *rk)
{
    for (int i = 0; i < 16; ++i) {
        s[i] ^= rk[i];
    }
}

void crypto_aes128_encrypt_block(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                                 uint8_t const in[CRYPTO_AES128_BLOCK],
                                 uint8_t out[CRYPTO_AES128_BLOCK])
{
    uint8_t rk[176];
    uint8_t s[16];
    aes_key_expansion(key, rk);
    memcpy(s, in, 16);

    aes_add_round_key(s, &rk[0]);
    for (int round = 1; round <= 10; ++round) {
        for (int i = 0; i < 16; ++i) {
            s[i] = aes_sbox[s[i]];
        }
        /* ShiftRows */
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9];  s[9]  = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = &s[c * 4];
                uint8_t tmp  = col[0];
                uint8_t tm   = (uint8_t)(col[0] ^ col[1] ^ col[2] ^ col[3]);
                col[0] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[0] ^ col[1])));
                col[1] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[1] ^ col[2])));
                col[2] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[2] ^ col[3])));
                col[3] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[3] ^ tmp)));
            }
        }
        aes_add_round_key(s, &rk[round * 16]);
    }
    memcpy(out, s, 16);
    crypto_memzero(rk, sizeof(rk));
    crypto_memzero(s, sizeof(s));
}

void crypto_aes128_decrypt_block(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                                 uint8_t const in[CRYPTO_AES128_BLOCK],
                                 uint8_t out[CRYPTO_AES128_BLOCK])
{
    uint8_t rk[176];
    uint8_t s[16];
    aes_key_expansion(key, rk);
    memcpy(s, in, 16);

    aes_add_round_key(s, &rk[10 * 16]);
    for (int round = 9; round >= 0; --round) {
        /* InvShiftRows */
        uint8_t t;
        t = s[13]; s[13] = s[9];  s[9]  = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2];  s[2]  = s[10]; s[10] = t;
        t = s[6];  s[6]  = s[14]; s[14] = t;
        t = s[3];  s[3]  = s[7];  s[7]  = s[11]; s[11] = s[15]; s[15] = t;

        for (int i = 0; i < 16; ++i) {
            s[i] = aes_rsbox[s[i]];
        }
        aes_add_round_key(s, &rk[round * 16]);

        if (round > 0) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = &s[c * 4];
                uint8_t a = col[0], b = col[1], d = col[2], e = col[3];
                col[0] = (uint8_t)(gf_mul(a, 0x0e) ^ gf_mul(b, 0x0b) ^ gf_mul(d, 0x0d) ^ gf_mul(e, 0x09));
                col[1] = (uint8_t)(gf_mul(a, 0x09) ^ gf_mul(b, 0x0e) ^ gf_mul(d, 0x0b) ^ gf_mul(e, 0x0d));
                col[2] = (uint8_t)(gf_mul(a, 0x0d) ^ gf_mul(b, 0x09) ^ gf_mul(d, 0x0e) ^ gf_mul(e, 0x0b));
                col[3] = (uint8_t)(gf_mul(a, 0x0b) ^ gf_mul(b, 0x0d) ^ gf_mul(d, 0x09) ^ gf_mul(e, 0x0e));
            }
        }
    }
    memcpy(out, s, 16);
    crypto_memzero(rk, sizeof(rk));
    crypto_memzero(s, sizeof(s));
}

void crypto_aes128_cbc_encrypt(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len)
{
    uint8_t prev[16];
    uint8_t blk[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0U; off + 16U <= len; off += 16U) {
        for (size_t i = 0U; i < 16U; ++i) {
            blk[i] = (uint8_t)(in[off + i] ^ prev[i]);
        }
        crypto_aes128_encrypt_block(key, blk, &out[off]);
        memcpy(prev, &out[off], 16);
    }
    crypto_memzero(prev, sizeof(prev));
    crypto_memzero(blk, sizeof(blk));
}

void crypto_aes128_cbc_decrypt(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len)
{
    uint8_t prev[16];
    uint8_t dec[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0U; off + 16U <= len; off += 16U) {
        crypto_aes128_decrypt_block(key, &in[off], dec);
        for (size_t i = 0U; i < 16U; ++i) {
            out[off + i] = (uint8_t)(dec[i] ^ prev[i]);
        }
        memcpy(prev, &in[off], 16);
    }
    crypto_memzero(prev, sizeof(prev));
    crypto_memzero(dec, sizeof(dec));
}

/*---------------------------------------------------------------------------
 * AES-256 (FIPS 197, 14 rounds for CTAP2 ClientPIN Protocol 1)
 *---------------------------------------------------------------------------*/
static void aes256_key_expansion(uint8_t const key[32], uint8_t rk[240])
{
    memcpy(rk, key, 32);
    for (int i = 8; i < 60; ++i) {
        uint8_t temp[4];
        memcpy(temp, &rk[(i - 1) * 4], 4);
        if ((i % 8) == 0) {
            uint8_t t = temp[0];
            temp[0] = (uint8_t)(aes_sbox[temp[1]] ^ aes_rcon[i / 8]);
            temp[1] = aes_sbox[temp[2]];
            temp[2] = aes_sbox[temp[3]];
            temp[3] = aes_sbox[t];
        } else if ((i % 8) == 4) {
            for (int j = 0; j < 4; ++j) {
                temp[j] = aes_sbox[temp[j]];
            }
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = (uint8_t)(rk[(i - 8) * 4 + j] ^ temp[j]);
        }
    }
}

static void aes256_encrypt_block(uint8_t const key[32],
                                 uint8_t const in[16], uint8_t out[16])
{
    uint8_t rk[240];
    uint8_t s[16];
    aes256_key_expansion(key, rk);
    memcpy(s, in, 16);

    aes_add_round_key(s, &rk[0]);
    for (int round = 1; round <= 14; ++round) {
        for (int i = 0; i < 16; ++i) {
            s[i] = aes_sbox[s[i]];
        }
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9];  s[9]  = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 14) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = &s[c * 4];
                uint8_t tmp  = col[0];
                uint8_t tm   = (uint8_t)(col[0] ^ col[1] ^ col[2] ^ col[3]);
                col[0] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[0] ^ col[1])));
                col[1] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[1] ^ col[2])));
                col[2] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[2] ^ col[3])));
                col[3] ^= (uint8_t)(tm ^ xtime((uint8_t)(col[3] ^ tmp)));
            }
        }
        aes_add_round_key(s, &rk[round * 16]);
    }
    memcpy(out, s, 16);
    crypto_memzero(rk, sizeof(rk));
    crypto_memzero(s, sizeof(s));
}

static void aes256_decrypt_block(uint8_t const key[32],
                                 uint8_t const in[16], uint8_t out[16])
{
    uint8_t rk[240];
    uint8_t s[16];
    aes256_key_expansion(key, rk);
    memcpy(s, in, 16);

    aes_add_round_key(s, &rk[14 * 16]);
    for (int round = 13; round >= 0; --round) {
        uint8_t t;
        t = s[13]; s[13] = s[9];  s[9]  = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2];  s[2]  = s[10]; s[10] = t;
        t = s[6];  s[6]  = s[14]; s[14] = t;
        t = s[3];  s[3]  = s[7];  s[7]  = s[11]; s[11] = s[15]; s[15] = t;

        for (int i = 0; i < 16; ++i) {
            s[i] = aes_rsbox[s[i]];
        }
        aes_add_round_key(s, &rk[round * 16]);

        if (round > 0) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = &s[c * 4];
                uint8_t a = col[0], b = col[1], d = col[2], e = col[3];
                col[0] = (uint8_t)(gf_mul(a, 0x0e) ^ gf_mul(b, 0x0b) ^ gf_mul(d, 0x0d) ^ gf_mul(e, 0x09));
                col[1] = (uint8_t)(gf_mul(a, 0x09) ^ gf_mul(b, 0x0e) ^ gf_mul(d, 0x0b) ^ gf_mul(e, 0x0d));
                col[2] = (uint8_t)(gf_mul(a, 0x0d) ^ gf_mul(b, 0x09) ^ gf_mul(d, 0x0e) ^ gf_mul(e, 0x0b));
                col[3] = (uint8_t)(gf_mul(a, 0x0b) ^ gf_mul(b, 0x0d) ^ gf_mul(d, 0x09) ^ gf_mul(e, 0x0e));
            }
        }
    }
    memcpy(out, s, 16);
    crypto_memzero(rk, sizeof(rk));
    crypto_memzero(s, sizeof(s));
}

void crypto_aes256_cbc_encrypt(uint8_t const key[CRYPTO_AES256_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len)
{
    uint8_t prev[16];
    uint8_t blk[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0U; off + 16U <= len; off += 16U) {
        for (size_t i = 0U; i < 16U; ++i) {
            blk[i] = (uint8_t)(in[off + i] ^ prev[i]);
        }
        aes256_encrypt_block(key, blk, &out[off]);
        memcpy(prev, &out[off], 16);
    }
    crypto_memzero(prev, sizeof(prev));
    crypto_memzero(blk, sizeof(blk));
}

void crypto_aes256_cbc_decrypt(uint8_t const key[CRYPTO_AES256_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len)
{
    uint8_t prev[16];
    uint8_t dec[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0U; off + 16U <= len; off += 16U) {
        aes256_decrypt_block(key, &in[off], dec);
        for (size_t i = 0U; i < 16U; ++i) {
            out[off + i] = (uint8_t)(dec[i] ^ prev[i]);
        }
        memcpy(prev, &in[off], 16);
    }
    crypto_memzero(prev, sizeof(prev));
    crypto_memzero(dec, sizeof(dec));
}

/*---------------------------------------------------------------------------
 * Hobby PRNG (SHA-256 counter DRBG seeded with MCU UID + ADC noise + timers)
 *---------------------------------------------------------------------------*/
static uint8_t  rng_state[CRYPTO_SHA256_SIZE];
static uint32_t rng_counter = 0U;

/* Collect 32 bits of LSB noise from ADC1 internal temperature sensor (CH18). */
static uint32_t sample_adc_noise(void)
{
    uint32_t noise = 0U;

    __HAL_RCC_ADC1_CLK_ENABLE();

    /* Wake internal temperature sensor and wait >t_START (~20 us at 96 MHz) */
    ADC->CCR |= ADC_CCR_TSVREFE;
    ADC1->CR1 = 0U;
    ADC1->CR2 = ADC_CR2_ADON;
    ADC1->SMPR1 = (0U << ((18U - 10U) * 3U));
    ADC1->SQR1 = 0U;          /* 1 conversion */
    ADC1->SQR3 = 18U;         /* Channel 18: internal temp sensor */

    for (volatile uint32_t d = 0U; d < 2000U; ++d) {
        __NOP();
    }

    /* Discard first 4 settling conversions, then collect 32 LSB noise bits */
    for (uint32_t bit = 0U; bit < 36U; ++bit) {
        ADC1->CR2 |= ADC_CR2_SWSTART;
        uint32_t guard = 50000U;
        while (((ADC1->SR & ADC_SR_EOC) == 0U) && (--guard > 0U)) {
            /* wait for end of conversion */
        }
        uint32_t sample = ADC1->DR;
        if (bit >= 4U) {
            noise = (noise << 1) ^ (sample & 1U) ^ ((SysTick->VAL & 1U));
        }
    }

    /* Power down ADC1 and internal sensor */
    ADC1->CR2 &= ~ADC_CR2_ADON;
    ADC->CCR &= ~ADC_CCR_TSVREFE;
    __HAL_RCC_ADC1_CLK_DISABLE();

    return noise;
}

void crypto_rng_init(void)
{
    uint32_t seed[8];
    seed[0] = *(volatile uint32_t *)(UID_BASE + 0U);
    seed[1] = *(volatile uint32_t *)(UID_BASE + 4U);
    seed[2] = *(volatile uint32_t *)(UID_BASE + 8U);
    seed[3] = HAL_GetTick();
    seed[4] = SysTick->VAL;
    seed[5] = sample_adc_noise();
    seed[6] = sample_adc_noise();
    seed[7] = 0x4B45594CU; /* "KEYL" */

    crypto_sha256((uint8_t const *)seed, sizeof(seed), rng_state);
    crypto_memzero(seed, sizeof(seed));
    rng_counter = 1U;
    uECC_set_rng(crypto_random_bytes);
}

void crypto_rng_mix(uint8_t const *entropy, size_t len)
{
    crypto_sha256_ctx_t ctx;
    uint32_t tick = HAL_GetTick();
    uint32_t sval = SysTick->VAL;

    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, rng_state, sizeof(rng_state));
    crypto_sha256_update(&ctx, (uint8_t const *)&tick, sizeof(tick));
    crypto_sha256_update(&ctx, (uint8_t const *)&sval, sizeof(sval));
    if (entropy != NULL && len > 0U) {
        crypto_sha256_update(&ctx, entropy, len);
    }
    crypto_sha256_final(&ctx, rng_state);
    crypto_memzero(&ctx, sizeof(ctx));
}

int crypto_random_bytes(uint8_t *dest, unsigned size)
{
    uint8_t block[CRYPTO_SHA256_SIZE];
    while (size > 0U) {
        crypto_sha256_ctx_t ctx;
        uint32_t cnt  = rng_counter++;
        uint32_t sval = SysTick->VAL;
        crypto_sha256_init(&ctx);
        crypto_sha256_update(&ctx, rng_state, sizeof(rng_state));
        crypto_sha256_update(&ctx, (uint8_t const *)&cnt, sizeof(cnt));
        crypto_sha256_update(&ctx, (uint8_t const *)&sval, sizeof(sval));
        crypto_sha256_final(&ctx, block);

        unsigned copy = (size > sizeof(block)) ? (unsigned)sizeof(block) : size;
        memcpy(dest, block, copy);
        dest += copy;
        size -= copy;
    }
    /* Ratchet state forward for basic backtracking resistance */
    crypto_rng_mix(block, sizeof(block));
    crypto_memzero(block, sizeof(block));
    return 1;
}

/*---------------------------------------------------------------------------
 * ECDSA P-256 (secp256r1)
 *---------------------------------------------------------------------------*/
bool crypto_p256_keygen(uint8_t pub[CRYPTO_P256_PUB_SIZE],
                        uint8_t priv[CRYPTO_P256_PRIV_SIZE])
{
    return uECC_make_key(pub, priv, uECC_secp256r1()) == 1;
}

bool crypto_p256_sign(uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                      uint8_t const hash[CRYPTO_SHA256_SIZE],
                      uint8_t sig[CRYPTO_P256_SIG_SIZE])
{
    return uECC_sign(priv, hash, CRYPTO_SHA256_SIZE, sig, uECC_secp256r1()) == 1;
}

bool crypto_p256_verify(uint8_t const pub[CRYPTO_P256_PUB_SIZE],
                        uint8_t const hash[CRYPTO_SHA256_SIZE],
                        uint8_t const sig[CRYPTO_P256_SIG_SIZE])
{
    return uECC_verify(pub, hash, CRYPTO_SHA256_SIZE, sig, uECC_secp256r1()) == 1;
}

bool crypto_p256_ecdh(uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                      uint8_t const peer_pub[CRYPTO_P256_PUB_SIZE],
                      uint8_t secret[CRYPTO_P256_ECDH_SIZE])
{
    return uECC_shared_secret(peer_pub, priv, secret, uECC_secp256r1()) == 1;
}

static size_t encode_der_int(uint8_t const *in, size_t in_len, uint8_t *out)
{
    size_t start = 0U;
    while (start + 1U < in_len && in[start] == 0x00U) {
        start++;
    }
    bool pad = (in[start] & 0x80U) != 0U;
    size_t val_len = (in_len - start) + (pad ? 1U : 0U);
    size_t idx = 0U;
    out[idx++] = 0x02U; /* INTEGER tag */
    out[idx++] = (uint8_t)val_len;
    if (pad) {
        out[idx++] = 0x00U;
    }
    memcpy(&out[idx], &in[start], in_len - start);
    return idx + (in_len - start);
}

size_t crypto_sig_to_der(uint8_t const raw_sig[CRYPTO_P256_SIG_SIZE], uint8_t *der)
{
    uint8_t tmp[72];
    size_t r_len = encode_der_int(&raw_sig[0], 32U, tmp);
    size_t s_len = encode_der_int(&raw_sig[32], 32U, &tmp[r_len]);
    size_t body_len = r_len + s_len;

    der[0] = 0x30U; /* SEQUENCE tag */
    der[1] = (uint8_t)body_len;
    memcpy(&der[2], tmp, body_len);
    return 2U + body_len;
}

/*---------------------------------------------------------------------------
 * Self-test using standard FIPS vectors + P-256 roundtrip
 *---------------------------------------------------------------------------*/
bool crypto_self_test(void)
{
    /* 1. SHA-256("abc") */
    static uint8_t const sha_abc_expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    uint8_t digest[32];
    crypto_sha256((uint8_t const *)"abc", 3U, digest);
    if (memcmp(digest, sha_abc_expected, 32U) != 0) {
        return false;
    }

    /* 2. AES-128 FIPS-197 Appendix B test vector */
    static uint8_t const aes_key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static uint8_t const aes_pt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    static uint8_t const aes_ct_expected[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t ct[16], pt[16];
    crypto_aes128_encrypt_block(aes_key, aes_pt, ct);
    if (memcmp(ct, aes_ct_expected, 16U) != 0) {
        return false;
    }
    crypto_aes128_decrypt_block(aes_key, ct, pt);
    if (memcmp(pt, aes_pt, 16U) != 0) {
        return false;
    }

    /* 2b. AES-256 FIPS-197 Appendix C.3 test vector */
    static uint8_t const aes256_key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static uint8_t const aes256_pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static uint8_t const aes256_ct_expected[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };
    uint8_t iv0[16] = {0};
    crypto_aes256_cbc_encrypt(aes256_key, iv0, aes256_pt, ct, 16U);
    if (memcmp(ct, aes256_ct_expected, 16U) != 0) {
        return false;
    }
    crypto_aes256_cbc_decrypt(aes256_key, iv0, ct, pt, 16U);
    if (memcmp(pt, aes256_pt, 16U) != 0) {
        return false;
    }

    /* 3. ECDSA P-256 keygen + sign + verify */
    uint8_t pub[CRYPTO_P256_PUB_SIZE];
    uint8_t priv[CRYPTO_P256_PRIV_SIZE];
    uint8_t sig[CRYPTO_P256_SIG_SIZE];
    bool ok = crypto_p256_keygen(pub, priv) &&
              crypto_p256_sign(priv, digest, sig) &&
              crypto_p256_verify(pub, digest, sig);
    crypto_memzero(priv, sizeof(priv));
    return ok;
}
