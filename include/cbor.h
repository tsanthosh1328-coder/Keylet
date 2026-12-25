#ifndef KEYLET_CBOR_H
#define KEYLET_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* CBOR major types (RFC 8949) */
#define CBOR_MT_UINT    0U
#define CBOR_MT_NEGINT  1U
#define CBOR_MT_BSTR    2U
#define CBOR_MT_TSTR    3U
#define CBOR_MT_ARRAY   4U
#define CBOR_MT_MAP     5U
#define CBOR_MT_SIMPLE  7U

/* Simple values */
#define CBOR_FALSE      20U
#define CBOR_TRUE       21U
#define CBOR_NULL       22U

/* Bounds-checked CBOR encoder */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     err;
} cbor_enc_t;

void cbor_enc_init(cbor_enc_t *e, uint8_t *buf, size_t cap);
void cbor_enc_uint(cbor_enc_t *e, uint64_t val);
void cbor_enc_int(cbor_enc_t *e, int64_t val);
void cbor_enc_bstr(cbor_enc_t *e, uint8_t const *data, size_t len);
void cbor_enc_tstr(cbor_enc_t *e, char const *str);
void cbor_enc_tstr_n(cbor_enc_t *e, char const *str, size_t len);
void cbor_enc_array(cbor_enc_t *e, size_t count);
void cbor_enc_map(cbor_enc_t *e, size_t count);
void cbor_enc_bool(cbor_enc_t *e, bool val);
void cbor_enc_raw(cbor_enc_t *e, uint8_t const *data, size_t len);

/* Bounds-checked CBOR decoder */
typedef struct {
    uint8_t const *buf;
    size_t         len;
    size_t         pos;
} cbor_dec_t;

void cbor_dec_init(cbor_dec_t *d, uint8_t const *buf, size_t len);
bool cbor_dec_eof(cbor_dec_t const *d);
bool cbor_dec_peek_type(cbor_dec_t const *d, uint8_t *mt_out);
bool cbor_dec_uint(cbor_dec_t *d, uint64_t *val_out);
bool cbor_dec_int(cbor_dec_t *d, int64_t *val_out);
bool cbor_dec_bstr(cbor_dec_t *d, uint8_t const **data_out, size_t *len_out);
bool cbor_dec_tstr(cbor_dec_t *d, char const **str_out, size_t *len_out);
bool cbor_dec_array(cbor_dec_t *d, size_t *count_out);
bool cbor_dec_map(cbor_dec_t *d, size_t *count_out);
bool cbor_dec_bool(cbor_dec_t *d, bool *val_out);
bool cbor_dec_skip(cbor_dec_t *d);

#endif /* KEYLET_CBOR_H */
