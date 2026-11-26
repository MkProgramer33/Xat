/* Versioned binary serialization of a session.

   v1 layout (all integers big-endian):
     "E2EE" magic(4) | version(1)=0x01 | role(1) 0=Bob/inviter 1=Alice/joiner | flags(2)
     DHs_priv(32) DHr(32) RK(32) CKs(32) CKr(32) HKs(32) HKr(32) NHKs(32) NHKr(32)
     Ns(4) Nr(4) PN(4) send_addr(32) recv_addr(32)
     n_skipped(4) then n_skipped * { HK(32) n(4) MK(32) }   (insertion order)
     SHA-256 of all preceding bytes (32)  -- corruption check only, NOT authentication
   Absent optional keys (flag bit clear) are written as zeros.
   flags: bit0 DHr, bit1 CKs, bit2 CKr, bit3 HKs, bit4 HKr, bit5 NHKs, bit6 NHKr.
   DHs_pub is recomputed from DHs_priv on load. */
#include <stdlib.h>
#include <string.h>
#include "e2ee_internal.h"

#define SER_MAGIC   "E2EE"
#define SER_VERSION 0x01
#define SER_FIXED   (4 + 1 + 1 + 2 + 9 * 32 + 3 * 4 + 2 * 32 + 4)
#define SER_ENTRY   (32 + 4 + 32)
#define FLAG_MASK   0x7Fu

static uint8_t *put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
    return p + 4;
}
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint8_t *putk(uint8_t *p, const uint8_t k[32], int present)
{
    if (present) memcpy(p, k, 32); else memset(p, 0, 32);
    return p + 32;
}

int e2ee_session_serialize(const e2ee_session *s, uint8_t **out, size_t *out_len)
{
    if (s == NULL || out == NULL || out_len == NULL) return E2EE_ERR_ARG;
    *out = NULL; *out_len = 0;
    const dr_state *d = &s->dr;
    if (d->n_skipped > E2EE_MAX_SKIPPED_TOTAL) return E2EE_ERR_STATE;
    size_t len = SER_FIXED + d->n_skipped * SER_ENTRY + 32;
    uint8_t *buf = malloc(len), *p = buf;
    if (buf == NULL) return E2EE_ERR_NOMEM;

    uint16_t flags = (uint16_t)((d->has_dhr ? 1 : 0) | (d->has_cks ? 2 : 0) | (d->has_ckr ? 4 : 0) |
                                (d->has_hks ? 8 : 0) | (d->has_hkr ? 16 : 0) |
                                (d->has_nhks ? 32 : 0) | (d->has_nhkr ? 64 : 0));
    memcpy(p, SER_MAGIC, 4); p += 4;
    *p++ = SER_VERSION;
    *p++ = s->initiator ? 1 : 0;
    *p++ = (uint8_t)(flags >> 8);
    *p++ = (uint8_t)flags;
    p = putk(p, d->dhs_priv, 1);
    p = putk(p, d->dhr, d->has_dhr);
    p = putk(p, d->rk, 1);
    p = putk(p, d->cks, d->has_cks);
    p = putk(p, d->ckr, d->has_ckr);
    p = putk(p, d->hks, d->has_hks);
    p = putk(p, d->hkr, d->has_hkr);
    p = putk(p, d->nhks, d->has_nhks);
    p = putk(p, d->nhkr, d->has_nhkr);
    p = put32(p, d->ns);
    p = put32(p, d->nr);
    p = put32(p, d->pn);
    memcpy(p, s->send_addr, 32); p += 32;
    memcpy(p, s->recv_addr, 32); p += 32;
    p = put32(p, (uint32_t)d->n_skipped);
    for (size_t i = 0; i < d->n_skipped; i++) {
        memcpy(p, d->skipped[i].hk, 32); p += 32;
        p = put32(p, d->skipped[i].n);
        memcpy(p, d->skipped[i].mk, 32); p += 32;
    }
    e2ee_sha256(buf, (size_t)(p - buf), p);
    *out = buf;
    *out_len = len;
    return E2EE_OK;
}

static const uint8_t *getk(const uint8_t *p, uint8_t k[32], int *present, int flag)
{
    memcpy(k, p, 32);
    if (present) *present = flag ? 1 : 0;
    return p + 32;
}

int e2ee_session_deserialize(const uint8_t *in, size_t in_len, e2ee_session **out)
{
    uint8_t digest[32];
    if (in == NULL || out == NULL) return E2EE_ERR_ARG;
    *out = NULL;
    if (in_len < SER_FIXED + 32) return E2EE_ERR_FORMAT;
    if (memcmp(in, SER_MAGIC, 4) != 0 || in[4] != SER_VERSION || in[5] > 1) return E2EE_ERR_FORMAT;
    uint16_t flags = (uint16_t)((in[6] << 8) | in[7]);
    if (flags & ~FLAG_MASK) return E2EE_ERR_FORMAT;
    uint32_t n_skipped = get32(in + SER_FIXED - 4);
    if (n_skipped > E2EE_MAX_SKIPPED_TOTAL) return E2EE_ERR_FORMAT;
    if (in_len != SER_FIXED + (size_t)n_skipped * SER_ENTRY + 32) return E2EE_ERR_FORMAT;
    e2ee_sha256(in, in_len - 32, digest);
    if (!e2ee_ct_equal(digest, in + in_len - 32, 32)) return E2EE_ERR_FORMAT;

    e2ee_session *s = e2ee_session_alloc();
    if (s == NULL) return E2EE_ERR_NOMEM;
    dr_state *d = &s->dr;
    const uint8_t *p = in + 8;
    s->initiator = in[5];
    p = getk(p, d->dhs_priv, NULL, 1);
    p = getk(p, d->dhr,  &d->has_dhr,  flags & 1);
    p = getk(p, d->rk, NULL, 1);
    p = getk(p, d->cks,  &d->has_cks,  flags & 2);
    p = getk(p, d->ckr,  &d->has_ckr,  flags & 4);
    p = getk(p, d->hks,  &d->has_hks,  flags & 8);
    p = getk(p, d->hkr,  &d->has_hkr,  flags & 16);
    p = getk(p, d->nhks, &d->has_nhks, flags & 32);
    p = getk(p, d->nhkr, &d->has_nhkr, flags & 64);
    d->ns = get32(p); p += 4;
    d->nr = get32(p); p += 4;
    d->pn = get32(p); p += 4;
    memcpy(s->send_addr, p, 32); p += 32;
    memcpy(s->recv_addr, p, 32); p += 32;
    p += 4;  /* n_skipped, already read */
    e2ee_x25519_pub(d->dhs_priv, d->dhs_pub);

    if (n_skipped) {
        d->skipped = malloc(n_skipped * sizeof *d->skipped);
        if (d->skipped == NULL) { e2ee_session_free(s); return E2EE_ERR_NOMEM; }
        d->cap_skipped = n_skipped;
        for (uint32_t i = 0; i < n_skipped; i++) {
            memcpy(d->skipped[i].hk, p, 32); p += 32;
            d->skipped[i].n = get32(p); p += 4;
            memcpy(d->skipped[i].mk, p, 32); p += 32;
        }
        d->n_skipped = n_skipped;
    }
    *out = s;
    return E2EE_OK;
}
