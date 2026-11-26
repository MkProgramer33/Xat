/* Padmé padding (Nikitin et al., PURBs 2019), byte-compatible with
   E2EE/fingerprinting/fingerprint.py: len(data) as 4-byte BE || data || zeros,
   total = max(padme(4 + len), 64). */
#include <string.h>
#include "e2ee_internal.h"

#define PAD_PREFIX   4u
#define PAD_MIN_SIZE 64u

static unsigned bit_length(uint64_t v)
{
    unsigned n = 0;
    while (v) { n++; v >>= 1; }
    return n;
}

uint64_t e2ee_padme_size(uint64_t length)
{
    if (length < 2) return length;
    unsigned e = bit_length(length) - 1;    /* floor(log2 L) */
    unsigned s = bit_length(e);             /* floor(log2 E) + 1 */
    if (e <= s) return length;              /* last_bits <= 0 */
    unsigned last_bits = e - s;
    uint64_t mask = ((uint64_t)1 << last_bits) - 1;
    return (length + mask) & ~mask;
}

size_t e2ee_pad_len(size_t data_len)
{
    uint64_t target = e2ee_padme_size((uint64_t)data_len + PAD_PREFIX);
    if (target < PAD_MIN_SIZE) target = PAD_MIN_SIZE;
    return (size_t)target;
}

int e2ee_pad(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len)
{
    if ((data == NULL && data_len) || out == NULL) return E2EE_ERR_ARG;
    if (data_len > E2EE_MAX_PLAINTEXT) return E2EE_ERR_ARG;
    if (out_len != e2ee_pad_len(data_len)) return E2EE_ERR_ARG;
    out[0] = (uint8_t)(data_len >> 24);
    out[1] = (uint8_t)(data_len >> 16);
    out[2] = (uint8_t)(data_len >> 8);
    out[3] = (uint8_t)(data_len);
    if (data_len) memcpy(out + PAD_PREFIX, data, data_len);
    memset(out + PAD_PREFIX + data_len, 0, out_len - PAD_PREFIX - data_len);
    return E2EE_OK;
}

int e2ee_unpad(const uint8_t *padded, size_t padded_len, const uint8_t **data, size_t *data_len)
{
    if (padded == NULL || data == NULL || data_len == NULL) return E2EE_ERR_ARG;
    if (padded_len < PAD_PREFIX) return E2EE_ERR_FORMAT;
    uint64_t len = ((uint64_t)padded[0] << 24) | ((uint64_t)padded[1] << 16) |
                   ((uint64_t)padded[2] << 8) | (uint64_t)padded[3];
    if (PAD_PREFIX + len > padded_len) return E2EE_ERR_FORMAT;
    *data = padded + PAD_PREFIX;
    *data_len = (size_t)len;
    return E2EE_OK;
}
