#include "storage.h"
#include "crypto.h"
#include "stm32f4xx_hal.h"

#include <string.h>

/* STM32F411CEU6 Sector 7: 0x08060000 - 0x0807FFFF (128 KB) */
#define STORAGE_FLASH_SECTOR    FLASH_SECTOR_7
#define STORAGE_BASE_ADDR       0x08060000U
#define STORAGE_SIZE_BYTES      (128U * 1024U)
#define STORAGE_MAGIC           0x4B45594CU /* "KEYL" */

/* Header layout (64 bytes, word-aligned) */
#define HEADER_MAGIC_ADDR       (STORAGE_BASE_ADDR + 0U)
#define HEADER_KEY_ADDR         (STORAGE_BASE_ADDR + 4U)
#define HEADER_SIZE_BYTES       64U

/* Append-only 32-bit monotonic counter log after header */
#define LOG_START_ADDR          (STORAGE_BASE_ADDR + HEADER_SIZE_BYTES)
#define LOG_SLOT_COUNT          ((STORAGE_SIZE_BYTES - HEADER_SIZE_BYTES) / 4U)

static uint8_t  master_key[STORAGE_MASTER_KEY_SIZE];
static uint32_t current_counter = 0U;
static uint32_t next_slot_index = 0U;

static bool erase_sector(void)
{
    FLASH_EraseInitTypeDef erase = {0};
    uint32_t sector_error = 0U;

    erase.TypeErase    = FLASH_TYPEERASE_SECTORS;
    erase.VoltageRange = FLASH_VOLTAGE_RANGE_3; /* 2.7 V - 3.6 V (32-bit word writes) */
    erase.Sector       = STORAGE_FLASH_SECTOR;
    erase.NbSectors    = 1U;

    return HAL_FLASHEx_Erase(&erase, &sector_error) == HAL_OK;
}

static bool write_header(uint8_t const key[STORAGE_MASTER_KEY_SIZE])
{
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, HEADER_MAGIC_ADDR, STORAGE_MAGIC) != HAL_OK) {
        return false;
    }
    for (uint32_t i = 0U; i < STORAGE_MASTER_KEY_SIZE; i += 4U) {
        uint32_t word;
        memcpy(&word, &key[i], 4U);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, HEADER_KEY_ADDR + i, word) != HAL_OK) {
            return false;
        }
    }
    return true;
}

static bool write_slot(uint32_t slot_index, uint32_t value)
{
    uint32_t addr = LOG_START_ADDR + (slot_index * 4U);
    return HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, addr, value) == HAL_OK;
}

bool storage_init(void)
{
    uint32_t magic = *(volatile uint32_t *)HEADER_MAGIC_ADDR;
    if (magic != STORAGE_MAGIC) {
        /* First boot: generate device master key and initialize sector */
        crypto_random_bytes(master_key, STORAGE_MASTER_KEY_SIZE);
        current_counter = 0U;
        next_slot_index = 0U;

        HAL_FLASH_Unlock();
        bool ok = erase_sector() && write_header(master_key);
        HAL_FLASH_Lock();
        return ok;
    }

    /* Load existing master key */
    for (uint32_t i = 0U; i < STORAGE_MASTER_KEY_SIZE; i += 4U) {
        uint32_t word = *(volatile uint32_t *)(HEADER_KEY_ADDR + i);
        memcpy(&master_key[i], &word, 4U);
    }

    /* Scan append-only counter log for the last written slot */
    current_counter = 0U;
    next_slot_index = 0U;
    for (uint32_t i = 0U; i < LOG_SLOT_COUNT; ++i) {
        uint32_t val = *(volatile uint32_t *)(LOG_START_ADDR + (i * 4U));
        if (val == 0xFFFFFFFFU) {
            next_slot_index = i;
            break;
        }
        current_counter = val;
        next_slot_index = i + 1U;
    }
    return true;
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
    bool ok = true;

    if (next_slot_index >= LOG_SLOT_COUNT) {
        /* Sector full: compact header + latest counter into a freshly erased sector */
        ok = erase_sector() && write_header(master_key) && write_slot(0U, next_val);
        if (ok) {
            next_slot_index = 1U;
        }
    } else {
        ok = write_slot(next_slot_index, next_val);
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
