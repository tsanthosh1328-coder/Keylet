#ifndef KEYLET_RK_H
#define KEYLET_RK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto.h"
#include "u2f.h"

#define RK_MAX_USER_ID_LEN    64U
#define RK_MAX_USER_NAME_LEN  64U

typedef struct {
    uint8_t rp_id_hash[CRYPTO_SHA256_SIZE];
    uint8_t cred_id[U2F_KEY_HANDLE_SIZE];
    uint8_t user_id[RK_MAX_USER_ID_LEN];
    uint8_t user_id_len;
    uint8_t user_name[RK_MAX_USER_NAME_LEN];
    uint8_t user_name_len;
} rk_entry_t;

/*
 * Store a resident credential in STM32F411 Flash Sector 5 (0x08020000, 128 KB).
 * Overwrites (tombstones) any existing entry with the same (rp_id_hash, user_id).
 * Returns false if Flash programming fails or the store is full.
 */
bool rk_store(uint8_t const rp_id_hash[CRYPTO_SHA256_SIZE],
              uint8_t const cred_id[U2F_KEY_HANDLE_SIZE],
              uint8_t const *user_id, size_t user_id_len,
              char const *user_name, size_t user_name_len);

/*
 * Find the most recent active resident credential matching rp_id_hash.
 * Returns true and populates `out` if found.
 */
bool rk_find_by_rp(uint8_t const rp_id_hash[CRYPTO_SHA256_SIZE], rk_entry_t *out);

/* Count active resident credentials currently stored in Sector 5. */
uint32_t rk_count_active(void);

#endif /* KEYLET_RK_H */
