#include "cbor.h"

#include <string.h>

/*---------------------------------------------------------------------------
 * Encoder
 *---------------------------------------------------------------------------*/
static void enc_byte(cbor_enc_t *e, uint8_t b)
{
    if (e->err || e->len >= e->cap) {
        e->err = true;
        return;
    }
    e->buf[e->len++] = b;
}

static void enc_bytes(cbor_enc_t *e, uint8_t const *data, size_t len)
{
    if (e->err || (len > e->cap - e->len)) {
        e->err = true;
        return;
    }
    if (len > 0U) {
        memcpy(&e->buf[e->len], data, len);
        e->len += len;
    }
}

static void enc_head(cbor_enc_t *e, uint8_t major, uint64_t val)
{
    uint8_t prefix = (uint8_t)(major << 5);
    if (val < 24U) {
        enc_byte(e, (uint8_t)(prefix | (uint8_t)val));
    } else if (val <= 0xFFU) {
        enc_byte(e, (uint8_t)(prefix | 24U));
        enc_byte(e, (uint8_t)val);
    } else if (val <= 0xFFFFU) {
        enc_byte(e, (uint8_t)(prefix | 25U));
        enc_byte(e, (uint8_t)((val >> 8) & 0xFFU));
        enc_byte(e, (uint8_t)(val & 0xFFU));
    } else if (val <= 0xFFFFFFFFU) {
        enc_byte(e, (uint8_t)(prefix | 26U));
        enc_byte(e, (uint8_t)((val >> 24) & 0xFFU));
        enc_byte(e, (uint8_t)((val >> 16) & 0xFFU));
        enc_byte(e, (uint8_t)((val >> 8) & 0xFFU));
        enc_byte(e, (uint8_t)(val & 0xFFU));
    } else {
        enc_byte(e, (uint8_t)(prefix | 27U));
        for (int shift = 56; shift >= 0; shift -= 8) {
            enc_byte(e, (uint8_t)((val >> (uint32_t)shift) & 0xFFU));
        }
    }
}

void cbor_enc_init(cbor_enc_t *e, uint8_t *buf, size_t cap)
{
    e->buf = buf;
    e->cap = cap;
    e->len = 0U;
    e->err = (buf == NULL);
}

void cbor_enc_uint(cbor_enc_t *e, uint64_t val)
{
    enc_head(e, CBOR_MT_UINT, val);
}

void cbor_enc_int(cbor_enc_t *e, int64_t val)
{
    if (val >= 0) {
        enc_head(e, CBOR_MT_UINT, (uint64_t)val);
    } else {
        enc_head(e, CBOR_MT_NEGINT, (uint64_t)(-(val + 1)));
    }
}

void cbor_enc_bstr(cbor_enc_t *e, uint8_t const *data, size_t len)
{
    enc_head(e, CBOR_MT_BSTR, len);
    enc_bytes(e, data, len);
}

void cbor_enc_tstr(cbor_enc_t *e, char const *str)
{
    cbor_enc_tstr_n(e, str, strlen(str));
}

void cbor_enc_tstr_n(cbor_enc_t *e, char const *str, size_t len)
{
    enc_head(e, CBOR_MT_TSTR, len);
    enc_bytes(e, (uint8_t const *)str, len);
}

void cbor_enc_array(cbor_enc_t *e, size_t count)
{
    enc_head(e, CBOR_MT_ARRAY, count);
}

void cbor_enc_map(cbor_enc_t *e, size_t count)
{
    enc_head(e, CBOR_MT_MAP, count);
}

void cbor_enc_bool(cbor_enc_t *e, bool val)
{
    enc_byte(e, (uint8_t)((CBOR_MT_SIMPLE << 5) | (val ? CBOR_TRUE : CBOR_FALSE)));
}

void cbor_enc_raw(cbor_enc_t *e, uint8_t const *data, size_t len)
{
    enc_bytes(e, data, len);
}

/*---------------------------------------------------------------------------
 * Decoder
 *---------------------------------------------------------------------------*/
static bool dec_head(cbor_dec_t *d, uint8_t *mt_out, uint64_t *val_out)
{
    if (d->pos >= d->len) {
        return false;
    }
    uint8_t ib = d->buf[d->pos++];
    uint8_t mt = (uint8_t)(ib >> 5);
    uint8_t ai = (uint8_t)(ib & 0x1FU);
    uint64_t val = 0U;

    if (ai < 24U) {
        val = ai;
    } else if (ai == 24U) {
        if (d->len - d->pos < 1U) {
            return false;
        }
        val = d->buf[d->pos++];
    } else if (ai == 25U) {
        if (d->len - d->pos < 2U) {
            return false;
        }
        val = ((uint64_t)d->buf[d->pos] << 8) | d->buf[d->pos + 1U];
        d->pos += 2U;
    } else if (ai == 26U) {
        if (d->len - d->pos < 4U) {
            return false;
        }
        val = ((uint64_t)d->buf[d->pos] << 24) |
              ((uint64_t)d->buf[d->pos + 1U] << 16) |
              ((uint64_t)d->buf[d->pos + 2U] << 8) |
              (uint64_t)d->buf[d->pos + 3U];
        d->pos += 4U;
    } else if (ai == 27U) {
        if (d->len - d->pos < 8U) {
            return false;
        }
        for (size_t i = 0U; i < 8U; ++i) {
            val = (val << 8) | d->buf[d->pos + i];
        }
        d->pos += 8U;
    } else {
        /* Indefinite-length items (ai == 31) and reserved values are rejected */
        return false;
    }

    if (mt_out != NULL) {
        *mt_out = mt;
    }
    if (val_out != NULL) {
        *val_out = val;
    }
    return true;
}

void cbor_dec_init(cbor_dec_t *d, uint8_t const *buf, size_t len)
{
    d->buf = buf;
    d->len = (buf != NULL) ? len : 0U;
    d->pos = 0U;
}

bool cbor_dec_eof(cbor_dec_t const *d)
{
    return d->pos >= d->len;
}

bool cbor_dec_peek_type(cbor_dec_t const *d, uint8_t *mt_out)
{
    if (d->pos >= d->len) {
        return false;
    }
    *mt_out = (uint8_t)(d->buf[d->pos] >> 5);
    return true;
}

bool cbor_dec_uint(cbor_dec_t *d, uint64_t *val_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_UINT) {
        return false;
    }
    *val_out = v;
    return true;
}

bool cbor_dec_int(cbor_dec_t *d, int64_t *val_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v)) {
        return false;
    }
    if (mt == CBOR_MT_UINT) {
        if (v > (uint64_t)INT64_MAX) {
            return false;
        }
        *val_out = (int64_t)v;
        return true;
    }
    if (mt == CBOR_MT_NEGINT) {
        if (v > (uint64_t)INT64_MAX) {
            return false;
        }
        *val_out = -1 - (int64_t)v;
        return true;
    }
    return false;
}

bool cbor_dec_bstr(cbor_dec_t *d, uint8_t const **data_out, size_t *len_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_BSTR) {
        return false;
    }
    if (v > (uint64_t)(d->len - d->pos)) {
        return false;
    }
    *data_out = &d->buf[d->pos];
    *len_out  = (size_t)v;
    d->pos += (size_t)v;
    return true;
}

bool cbor_dec_tstr(cbor_dec_t *d, char const **str_out, size_t *len_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_TSTR) {
        return false;
    }
    if (v > (uint64_t)(d->len - d->pos)) {
        return false;
    }
    *str_out = (char const *)&d->buf[d->pos];
    *len_out = (size_t)v;
    d->pos += (size_t)v;
    return true;
}

bool cbor_dec_array(cbor_dec_t *d, size_t *count_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_ARRAY || v > d->len) {
        return false;
    }
    *count_out = (size_t)v;
    return true;
}

bool cbor_dec_map(cbor_dec_t *d, size_t *count_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_MAP || v > d->len) {
        return false;
    }
    *count_out = (size_t)v;
    return true;
}

bool cbor_dec_bool(cbor_dec_t *d, bool *val_out)
{
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v) || mt != CBOR_MT_SIMPLE) {
        return false;
    }
    if (v == CBOR_TRUE) {
        *val_out = true;
        return true;
    }
    if (v == CBOR_FALSE) {
        *val_out = false;
        return true;
    }
    return false;
}

static bool skip_depth(cbor_dec_t *d, uint32_t depth)
{
    if (depth > 8U) {
        return false;
    }
    uint8_t mt = 0U;
    uint64_t v = 0U;
    if (!dec_head(d, &mt, &v)) {
        return false;
    }

    switch (mt) {
    case CBOR_MT_UINT:
    case CBOR_MT_NEGINT:
    case CBOR_MT_SIMPLE:
        return true;

    case CBOR_MT_BSTR:
    case CBOR_MT_TSTR:
        if (v > (uint64_t)(d->len - d->pos)) {
            return false;
        }
        d->pos += (size_t)v;
        return true;

    case CBOR_MT_ARRAY:
        if (v > d->len) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)v; ++i) {
            if (!skip_depth(d, depth + 1U)) {
                return false;
            }
        }
        return true;

    case CBOR_MT_MAP:
        if (v > d->len) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)v; ++i) {
            if (!skip_depth(d, depth + 1U) || !skip_depth(d, depth + 1U)) {
                return false;
            }
        }
        return true;

    case 6U: /* Semantic tag */
        return skip_depth(d, depth + 1U);

    default:
        return false;
    }
}

bool cbor_dec_skip(cbor_dec_t *d)
{
    return skip_depth(d, 0U);
}
