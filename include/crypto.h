#ifndef KEYLET_CRYPTO_H
#define KEYLET_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_SHA256_SIZE      32U
#define CRYPTO_AES128_KEY_SIZE  16U
#define CRYPTO_AES256_KEY_SIZE  32U
#define CRYPTO_AES128_BLOCK     16U
#define CRYPTO_P256_PRIV_SIZE   32U
#define CRYPTO_P256_PUB_SIZE    64U  /* raw X(32) || Y(32) */
#define CRYPTO_P256_SIG_SIZE    64U  /* raw R(32) || S(32) */
#define CRYPTO_P256_ECDH_SIZE   32U  /* shared X coordinate */

/* Non-elidable secret memory wipe (volatile loop + compiler barrier). */
void crypto_memzero(void *ptr, size_t len);

/* SHA-256 streaming context */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} crypto_sha256_ctx_t;

void crypto_sha256_init(crypto_sha256_ctx_t *ctx);
void crypto_sha256_update(crypto_sha256_ctx_t *ctx, uint8_t const *data, size_t len);
void crypto_sha256_final(crypto_sha256_ctx_t *ctx, uint8_t out[CRYPTO_SHA256_SIZE]);
void crypto_sha256(uint8_t const *data, size_t len, uint8_t out[CRYPTO_SHA256_SIZE]);

/* HMAC-SHA256 */
void crypto_hmac_sha256(uint8_t const *key, size_t key_len,
                        uint8_t const *msg, size_t msg_len,
                        uint8_t out[CRYPTO_SHA256_SIZE]);

/* AES-128 block & CBC (key-handle wrapping) */
void crypto_aes128_encrypt_block(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                                 uint8_t const in[CRYPTO_AES128_BLOCK],
                                 uint8_t out[CRYPTO_AES128_BLOCK]);
void crypto_aes128_decrypt_block(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                                 uint8_t const in[CRYPTO_AES128_BLOCK],
                                 uint8_t out[CRYPTO_AES128_BLOCK]);
void crypto_aes128_cbc_encrypt(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len);
void crypto_aes128_cbc_decrypt(uint8_t const key[CRYPTO_AES128_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len);

/* AES-256 CBC (CTAP2 ClientPIN PIN/UV Auth Protocol 1) */
void crypto_aes256_cbc_encrypt(uint8_t const key[CRYPTO_AES256_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len);
void crypto_aes256_cbc_decrypt(uint8_t const key[CRYPTO_AES256_KEY_SIZE],
                               uint8_t const iv[CRYPTO_AES128_BLOCK],
                               uint8_t const *in, uint8_t *out, size_t len);

/*
 * Hobby PRNG (NOT hardware TRNG — STM32F411 has no RNG peripheral).
 * Seeded from 96-bit MCU UID, SysTick, HAL_GetTick, and caller entropy.
 */
void crypto_rng_init(void);
void crypto_rng_mix(uint8_t const *entropy, size_t len);
int  crypto_random_bytes(uint8_t *dest, unsigned size);

/* ECDSA P-256 (secp256r1 via micro-ecc) */
bool crypto_p256_keygen(uint8_t pub[CRYPTO_P256_PUB_SIZE],
                        uint8_t priv[CRYPTO_P256_PRIV_SIZE]);
bool crypto_p256_sign(uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                      uint8_t const hash[CRYPTO_SHA256_SIZE],
                      uint8_t sig[CRYPTO_P256_SIG_SIZE]);
bool crypto_p256_verify(uint8_t const pub[CRYPTO_P256_PUB_SIZE],
                        uint8_t const hash[CRYPTO_SHA256_SIZE],
                        uint8_t const sig[CRYPTO_P256_SIG_SIZE]);
bool crypto_p256_ecdh(uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                      uint8_t const peer_pub[CRYPTO_P256_PUB_SIZE],
                      uint8_t secret[CRYPTO_P256_ECDH_SIZE]);

/* Encode a 64-byte raw (R||S) ECDSA signature into ASN.1 DER (max 72 bytes). */
size_t crypto_sig_to_der(uint8_t const raw_sig[CRYPTO_P256_SIG_SIZE], uint8_t *der);

/* Run quick self-tests on SHA-256, AES-128, and P-256 sign/verify. */
bool crypto_self_test(void);

#endif /* KEYLET_CRYPTO_H */
