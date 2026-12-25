#ifndef KEYLET_STORAGE_H
#define KEYLET_STORAGE_H

#include <stdbool.h>
#include <stdint.h>

#define STORAGE_MASTER_KEY_SIZE 32U

/*
 * Initialize persistent Flash storage in STM32F411 Sector 7 (0x08060000, 128 KB).
 * On first boot, generates and stores a 32-byte device master key and initializes
 * the monotonic signature counter to 0.
 */
bool storage_init(void);

/* Returns pointer to the 32-byte device master key (first 16B = AES, last 16B = HMAC). */
uint8_t const *storage_get_master_key(void);

/* Returns current monotonic counter value without incrementing. */
uint32_t storage_get_counter(void);

/* Atomically increments and persists the monotonic counter in Flash. */
bool storage_increment_counter(uint32_t *new_value);

#endif /* KEYLET_STORAGE_H */
