#include "storage.h"
#include "crypto.h"
#include "stm32f4xx_hal.h"

#include <string.h>

/*
 * Power-loss-safe A/B dual-sector Flash storage on STM32F411CEU6:
 *   Sector 6: 0x08040000 - 0x0805FFFF (128 KB)
 *   Sector 7: 0x08060000 - 0x0807FFFF (128 KB)
 *
 * V2 header (64 bytes, word-aligned):
 *   +0x00: magic       = 0x4B455932 ("KEY2")
 *   +0x04: generation  = monotonic rollover epoch (0, 1, 2, ...)
 *   +0x08: master_key  = 32 bytes (AES-128 key + HMAC-SHA256 key)
 *   +0x28: commit_flag = 0x5A5A5A5A (programmed LAST after header + initial counter)
 *
 * Legacy V1 migration (Sector 7 only):
 *   +0x00: magic = 0x4B45594C ("KEYL"), +0x04: master_key[32], +0x40: counter log
 */
#define STORAGE_SECTOR_SIZE     (128U * 1024U)
#define STORAGE_HEADER_SIZE     64U
#define STORAGE_LOG_SLOTS       ((STORAGE_SECTOR_SIZE - STORAGE_HEADER_SIZE) / 4U)

#define STORAGE_MAGIC_V2        0x4B455932U /* "KEY2" */
#define STORAGE_MAGIC_V1        0x4B45594CU /* "KEYL" */
#define STORAGE_COMMIT_FLAG     0x5A5A5A5AU

#define OFF_MAGIC               0x00U
#define OFF_GENERATION          0x04U
#define OFF_MASTER_KEY          0x08U
#define OFF_COMMIT_FLAG         0x28U

typedef struct {
    uint32_t sector;
    uint32_t base_addr;
} storage_bank_t;

static const storage_bank_t banks[2] = {
    { FLASH_SECTOR_6, 0x08040000U },
    { FLASH_SECTOR_7, 0x08060000U }
};

static uint8_t  master_key[STORAGE_MASTER_KEY_SIZE];
static uint32_t current_counter = 0U;
static uint32_t current_gen     = 0U;
static uint32_t active_bank     = 0U;
static uint32_t next_slot_index = 0U;

static uint32_t read_word(uint32_t addr)
{
    return *(volatile uint32_t *)addr;
}

static bool bank_is_valid_v2(uint32_t idx, uint32_t *gen_out)
{
    uint32_t base = banks[idx].base_addr;
    if (read_word(base + OFF_MAGIC) != STORAGE_MAGIC_V2) {
        return false;
    }
    if (read_word(base + OFF_COMMIT_FLAG) != STORAGE_COMMIT_FLAG) {
        return false;
    }
    if (gen_out != NULL) {
        *gen_out = read_word(base + OFF_GENERATION);
    }
    return true;
}

static bool erase_bank(uint32_t idx)
{
    FLASH_EraseInitTypeDef erase = {0};
    uint32_t sector_error = 0U;

    erase.TypeErase    = FLASH_TYPEERASE_SECTORS;
    erase.VoltageRange = FLASH_VOLTAGE_RANGE_3; /* 2.7 V - 3.6 V (32-bit word writes) */
    erase.Sector       = banks[idx].sector;
    erase.NbSectors    = 1U;

    return HAL_FLASHEx_Erase(&erase, &sector_error) == HAL_OK;
}

static bool write_slot(uint32_t idx, uint32_t slot_index, uint32_t value)
{
    uint32_t addr = banks[idx].base_addr + STORAGE_HEADER_SIZE + (slot_index * 4U);
    return HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, addr, value) == HAL_OK;
}

static bool write_bank_v2(uint32_t idx, uint32_t gen,
                          uint8_t const key[STORAGE_MASTER_KEY_SIZE],
                          uint32_t initial_counter, bool has_counter)
{
    uint32_t base = banks[idx].base_addr;

    if (!erase_bank(idx)) {
        return false;
    }
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + OFF_MAGIC, STORAGE_MAGIC_V2) != HAL_OK) {
        return false;
    }
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + OFF_GENERATION, gen) != HAL_OK) {
        return false;
    }
    for (uint32_t i = 0U; i < STORAGE_MASTER_KEY_SIZE; i += 4U) {
        uint32_t word;
        memcpy(&word, &key[i], 4U);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + OFF_MASTER_KEY + i, word) != HAL_OK) {
            return false;
        }
    }
    if (has_counter && !write_slot(idx, 0U, initial_counter)) {
        return false;
    }
    /* Commit flag written last so torn writes are never mistaken for valid banks */
    return HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + OFF_COMMIT_FLAG,
                             STORAGE_COMMIT_FLAG) == HAL_OK;
}

static void load_key_from_addr(uint32_t key_addr)
{
    for (uint32_t i = 0U; i < STORAGE_MASTER_KEY_SIZE; i += 4U) {
        uint32_t word = read_word(key_addr + i);
        memcpy(&master_key[i], &word, 4U);
    }
}

static void scan_counter_log(uint32_t idx)
{
    uint32_t log_base = banks[idx].base_addr + STORAGE_HEADER_SIZE;
    current_counter = 0U;
    next_slot_index = 0U;
    for (uint32_t i = 0U; i < STORAGE_LOG_SLOTS; ++i) {
        uint32_t val = read_word(log_base + (i * 4U));
        if (val == 0xFFFFFFFFU) {
            next_slot_index = i;
            break;
        }
        current_counter = val;
        next_slot_index = i + 1U;
    }
}

bool storage_init(void)
{
    uint32_t gen0 = 0U, gen1 = 0U;
    bool ok0 = bank_is_valid_v2(0U, &gen0);
    bool ok1 = bank_is_valid_v2(1U, &gen1);

    if (ok0 || ok1) {
        /* Choose the valid bank with the highest generation (wrap-safe signed diff) */
        if (ok0 && ok1) {
            active_bank = ((int32_t)(gen1 - gen0) > 0) ? 1U : 0U;
            current_gen = (active_bank == 1U) ? gen1 : gen0;
        } else {
            active_bank = ok0 ? 0U : 1U;
            current_gen = ok0 ? gen0 : gen1;
        }
        load_key_from_addr(banks[active_bank].base_addr + OFF_MASTER_KEY);
        scan_counter_log(active_bank);
        return true;
    }

    /* Check for legacy V1 Sector 7 storage and migrate seamlessly into Sector 6 */
    if (read_word(banks[1].base_addr) == STORAGE_MAGIC_V1) {
        load_key_from_addr(banks[1].base_addr + 4U);
        scan_counter_log(1U);
        current_gen = 1U;
        active_bank = 0U;

        HAL_FLASH_Unlock();
        bool ok = write_bank_v2(0U, current_gen, master_key,
                                current_counter, (current_counter > 0U));
        if (ok) {
            (void)erase_bank(1U);
        }
        HAL_FLASH_Lock();
        next_slot_index = (current_counter > 0U) ? 1U : 0U;
        return ok;
    }

    /* Fresh device: generate master key and initialize bank 0 */
    crypto_random_bytes(master_key, STORAGE_MASTER_KEY_SIZE);
    current_counter = 0U;
    current_gen     = 1U;
    active_bank     = 0U;
    next_slot_index = 0U;

    HAL_FLASH_Unlock();
    bool ok = write_bank_v2(0U, current_gen, master_key, 0U, false);
    HAL_FLASH_Lock();
    return ok;
}

uint8_t const *storage_get_master_key(void)
{
    return master_key;
}

uint32_t storage_get_counter(void)
{
    return current_counter;
}

bool storage_increment_counter(uint32_t *new_value)
{
    uint32_t next_val = current_counter + 1U;
    if (next_val == 0xFFFFFFFFU) {
        next_val = 1U;
    }

    HAL_FLASH_Unlock();
    bool ok;

    if (next_slot_index >= STORAGE_LOG_SLOTS) {
        /* Active bank full: write new bank completely BEFORE erasing old bank */
        uint32_t next_bank = active_bank ^ 1U;
        uint32_t next_gen  = current_gen + 1U;
        ok = write_bank_v2(next_bank, next_gen, master_key, next_val, true);
        if (ok) {
            uint32_t old_bank = active_bank;
            active_bank     = next_bank;
            current_gen     = next_gen;
            next_slot_index = 1U;
            (void)erase_bank(old_bank);
        }
    } else {
        ok = write_slot(active_bank, next_slot_index, next_val);
        if (ok) {
            next_slot_index++;
        }
    }

    HAL_FLASH_Lock();

    if (!ok) {
        return false;
    }

    current_counter = next_val;
    if (new_value != NULL) {
        *new_value = current_counter;
    }
    return true;
}
