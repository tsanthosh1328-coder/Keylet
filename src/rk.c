#include "rk.h"
#include "stm32f4xx_hal.h"

#include <string.h>

/*
 * Discoverable credential (resident key) store in STM32F411 Sector 5:
 *   Sector 5: 0x08020000 - 0x0803FFFF (128 KB = 512 slots * 256 bytes)
 *
 * Only wrapped cred_id[64] (AES-128-CBC + HMAC-SHA256) is stored here,
 * never raw private keys.
 */
#define RK_BASE_ADDR        0x08020000U
#define RK_SECTOR_SIZE      (128U * 1024U)
#define RK_SLOT_SIZE        256U
#define RK_SLOT_COUNT       (RK_SECTOR_SIZE / RK_SLOT_SIZE)

#define RK_MAGIC            0x524B3031U /* "RK01" */
#define RK_FLAGS_ACTIVE     0xFFFFFFFFU
#define RK_FLAGS_TOMBSTONE  0x00000000U

typedef struct {
    uint32_t magic;
    uint32_t flags;
    uint8_t  rp_id_hash[CRYPTO_SHA256_SIZE];
    uint8_t  cred_id[U2F_KEY_HANDLE_SIZE];
    uint8_t  user_id_len;
    uint8_t  user_name_len;
    uint16_t reserved;
    uint8_t  user_id[RK_MAX_USER_ID_LEN];
    uint8_t  user_name[RK_MAX_USER_NAME_LEN];
    uint8_t  pad[20];
} rk_slot_t;

_Static_assert(sizeof(rk_slot_t) == RK_SLOT_SIZE, "rk_slot_t must be 256 bytes");

static rk_slot_t const *slot_ptr(uint32_t idx)
{
    return (rk_slot_t const *)(RK_BASE_ADDR + (idx * RK_SLOT_SIZE));
}

static uint32_t find_free_slot(void)
{
    for (uint32_t i = 0U; i < RK_SLOT_COUNT; ++i) {
        if (slot_ptr(i)->magic == 0xFFFFFFFFU) {
            return i;
        }
    }
    return RK_SLOT_COUNT;
}

static bool program_words(uint32_t addr, void const *data, size_t len)
{
    uint8_t const *p = (uint8_t const *)data;
    for (size_t off = 0U; off < len; off += 4U) {
        uint32_t word;
        memcpy(&word, p + off, 4U);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, addr + (uint32_t)off, word) != HAL_OK) {
            return false;
        }
    }
    return true;
}

bool rk_store(uint8_t const rp_id_hash[CRYPTO_SHA256_SIZE],
              uint8_t const cred_id[U2F_KEY_HANDLE_SIZE],
              uint8_t const *user_id, size_t user_id_len,
              char const *user_name, size_t user_name_len)
{
    if (user_id_len > RK_MAX_USER_ID_LEN) {
        user_id_len = RK_MAX_USER_ID_LEN;
    }
    if (user_name_len > RK_MAX_USER_NAME_LEN) {
        user_name_len = RK_MAX_USER_NAME_LEN;
    }

    uint32_t free_idx = find_free_slot();
    if (free_idx >= RK_SLOT_COUNT) {
        return false;
    }

    rk_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    slot.magic         = RK_MAGIC;
    slot.flags         = RK_FLAGS_ACTIVE;
    slot.user_id_len   = (uint8_t)user_id_len;
    slot.user_name_len = (uint8_t)user_name_len;
    memcpy(slot.rp_id_hash, rp_id_hash, CRYPTO_SHA256_SIZE);
    memcpy(slot.cred_id, cred_id, U2F_KEY_HANDLE_SIZE);
    if (user_id != NULL && user_id_len > 0U) {
        memcpy(slot.user_id, user_id, user_id_len);
    }
    if (user_name != NULL && user_name_len > 0U) {
        memcpy(slot.user_name, user_name, user_name_len);
    }

    HAL_FLASH_Unlock();

    /* Write and commit new slot FIRST (magic last) so power loss never drops both */
    uint32_t new_addr = RK_BASE_ADDR + (free_idx * RK_SLOT_SIZE);
    bool ok = program_words(new_addr + 4U, ((uint8_t const *)&slot) + 4U,
                            sizeof(slot) - 4U) &&
              (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, new_addr, RK_MAGIC) == HAL_OK);

    /* Only tombstone previous matching (rp_id_hash, user_id) entries after commit */
    if (ok) {
        for (uint32_t i = 0U; i < free_idx; ++i) {
            rk_slot_t const *cur = slot_ptr(i);
            if (cur->magic != RK_MAGIC || cur->flags != RK_FLAGS_ACTIVE) {
                continue;
            }
            if (memcmp(cur->rp_id_hash, rp_id_hash, CRYPTO_SHA256_SIZE) == 0 &&
                cur->user_id_len == slot.user_id_len &&
                memcmp(cur->user_id, slot.user_id, slot.user_id_len) == 0) {
                uint32_t flags_addr = RK_BASE_ADDR + (i * RK_SLOT_SIZE) + 4U;
                (void)HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, flags_addr, RK_FLAGS_TOMBSTONE);
            }
        }
    }

    HAL_FLASH_Lock();
    return ok;
}

bool rk_find_by_rp(uint8_t const rp_id_hash[CRYPTO_SHA256_SIZE], rk_entry_t *out)
{
    bool found = false;

    for (uint32_t i = 0U; i < RK_SLOT_COUNT; ++i) {
        rk_slot_t const *cur = slot_ptr(i);
        if (cur->magic == 0xFFFFFFFFU) {
            break;
        }
        if (cur->magic != RK_MAGIC || cur->flags != RK_FLAGS_ACTIVE) {
            continue;
        }
        if (memcmp(cur->rp_id_hash, rp_id_hash, CRYPTO_SHA256_SIZE) == 0) {
            memcpy(out->rp_id_hash, cur->rp_id_hash, CRYPTO_SHA256_SIZE);
            memcpy(out->cred_id, cur->cred_id, U2F_KEY_HANDLE_SIZE);
            out->user_id_len = (cur->user_id_len <= RK_MAX_USER_ID_LEN)
                                   ? cur->user_id_len
                                   : RK_MAX_USER_ID_LEN;
            out->user_name_len = (cur->user_name_len <= RK_MAX_USER_NAME_LEN)
                                     ? cur->user_name_len
                                     : RK_MAX_USER_NAME_LEN;
            memcpy(out->user_id, cur->user_id, out->user_id_len);
            memcpy(out->user_name, cur->user_name, out->user_name_len);
            found = true;
        }
    }

    return found;
}

uint32_t rk_count_active(void)
{
    uint32_t count = 0U;
    for (uint32_t i = 0U; i < RK_SLOT_COUNT; ++i) {
        rk_slot_t const *cur = slot_ptr(i);
        if (cur->magic == 0xFFFFFFFFU) {
            break;
        }
        if (cur->magic == RK_MAGIC && cur->flags == RK_FLAGS_ACTIVE) {
            count++;
        }
    }
    return count;
}
