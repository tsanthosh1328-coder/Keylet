#ifndef KEYLET_PIN_H
#define KEYLET_PIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Initialize PIN Flash storage (Sector 4) and ephemeral ECDH keypair + token. */
bool pin_init(void);

/* Returns true if a ClientPIN has been configured on the device. */
bool pin_is_set(void);

/* Returns remaining PIN retry attempts (0..8). */
uint8_t pin_get_retries(void);

/* Handle CTAP2 command 0x06 (authenticatorClientPIN, PIN/UV Protocol 1). */
uint16_t pin_handle_cbor(uint8_t const *payload, uint16_t payload_len,
                         uint8_t *resp, uint16_t resp_max);

/* Verify pinUvAuthParam == LEFT(HMAC-SHA256(pin_token, msg), 16). */
bool pin_verify_auth_param(uint8_t const *msg, size_t msg_len,
                           uint8_t const *param, size_t param_len);

#endif /* KEYLET_PIN_H */
