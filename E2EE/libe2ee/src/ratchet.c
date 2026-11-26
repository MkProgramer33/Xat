/* Double Ratchet with header encryption (Signal spec rev. 4, Section 4),
   byte-compatible with E2EE/protocol/protocol.py (header_encryption=True). */
#include <stdlib.h>
#include <string.h>
#include "e2ee_internal.h"

static const char INFO_ROOT_HE[]   = "DoubleRatchetHE_RootKDF";
static const char INFO_MSG_KEYS[]  = "DoubleRatchet_MsgKeys";
static const char INFO_HDR_KEYS[]  = "DoubleRatchetHE_HeaderKeys";
static const char INFO_NEXT_ADDR[] = "PBB Protocol Next Address";

#define INFO(x) (const uint8_t *)(x), (sizeof(x) - 1)

/* ---------------------------------------------------------------- KDFs */

/* -> (root key, chain key, next header key) */
static int kdf_rk_he(const uint8_t rk[32], const uint8_t dh_out[32],
                     uint8_t rk_out[32], uint8_t ck_out[32], uint8_t nhk_out[32])
{
    uint8_t okm[96];
    int rc = e2ee_hkdf(rk, 32, dh_out, 32, INFO(INFO_ROOT_HE), okm, sizeof okm);
    if (rc == E2EE_OK) {
        memcpy(rk_out, okm, 32);
        memcpy(ck_out, okm + 32, 32);
        memcpy(nhk_out, okm + 64, 32);
    }
    e2ee_wipe(okm, sizeof okm);
    return rc;
}

/* -> (next chain key, message key): HMAC(ck, 0x02), HMAC(ck, 0x01) */
static void kdf_ck(const uint8_t ck[32], uint8_t next_ck[32], uint8_t mk[32])
{
    static const uint8_t c2 = 0x02, c1 = 0x01;
    uint8_t tmp[32];
    e2ee_hmac_sha256(ck, 32, &c1, 1, mk);
    e2ee_hmac_sha256(ck, 32, &c2, 1, tmp);   /* tmp: next_ck may alias ck */
    memcpy(next_ck, tmp, 32);
    e2ee_wipe(tmp, sizeof tmp);
}

int e2ee_derive_next_address(const uint8_t mk[32], const uint8_t address[32], uint8_t out[32])
{
    return e2ee_hkdf(address, 32, mk, 32, INFO(INFO_NEXT_ADDR), out, 32);
}

/* ------------------------------------------------- message AEAD (7.2) */

static int msg_keys(const uint8_t mk[32], uint8_t okm[80])
{
    return e2ee_hkdf(NULL, 0, mk, 32, INFO(INFO_MSG_KEYS), okm, 80);  /* enc | auth | iv */
}

/* ad = len(AD)=0 as 4 bytes BE || enc_header  (AD is always empty) */
static void build_ad(const uint8_t enc_header[E2EE_ENC_HEADER_LEN],
                     uint8_t ad[4 + E2EE_ENC_HEADER_LEN])
{
    memset(ad, 0, 4);
    memcpy(ad + 4, enc_header, E2EE_ENC_HEADER_LEN);
}

static int msg_encrypt(const uint8_t mk[32], const uint8_t *pt, size_t pt_len,
                       const uint8_t *ad, size_t ad_len, uint8_t **out, size_t *out_len)
{
    uint8_t okm[80];
    size_t body_cap = (pt_len / 16 + 1) * 16, body_len = 0;
    uint8_t *buf = malloc(body_cap + 16 + E2EE_MAC_LEN);
    if (buf == NULL) return E2EE_ERR_NOMEM;
    int rc = msg_keys(mk, okm);
    if (rc == E2EE_OK)
        rc = e2ee_aes256_cbc_encrypt(okm, okm + 64, pt, pt_len, buf, &body_len);
    if (rc == E2EE_OK) {
        e2ee_hmac_sha256_2(okm + 32, 32, ad, ad_len, buf, body_len, buf + body_len);
        *out = buf;
        *out_len = body_len + E2EE_MAC_LEN;
    } else {
        e2ee_wipe(buf, body_cap + 16 + E2EE_MAC_LEN);
        free(buf);
    }
    e2ee_wipe(okm, sizeof okm);
    return rc;
}

static int msg_decrypt(const uint8_t mk[32], const uint8_t *ct, size_t ct_len,
                       const uint8_t *ad, size_t ad_len, uint8_t **out, size_t *out_len)
{
    uint8_t okm[80], tag[32];
    if (ct_len < E2EE_AES_BLOCK + E2EE_MAC_LEN || (ct_len - E2EE_MAC_LEN) % E2EE_AES_BLOCK)
        return E2EE_ERR_FORMAT;
    size_t body_len = ct_len - E2EE_MAC_LEN, pt_len = 0;
    int rc = msg_keys(mk, okm);
    if (rc != E2EE_OK) goto done;
    e2ee_hmac_sha256_2(okm + 32, 32, ad, ad_len, ct, body_len, tag);
    if (!e2ee_ct_equal(tag, ct + body_len, 32)) { rc = E2EE_ERR_AUTH; goto done; }
    uint8_t *buf = malloc(body_len + 16);
    if (buf == NULL) { rc = E2EE_ERR_NOMEM; goto done; }
    if (e2ee_aes256_cbc_decrypt(okm, okm + 64, ct, body_len, buf, &pt_len) != E2EE_OK) {
        e2ee_wipe(buf, body_len + 16);
        free(buf);
        rc = E2EE_ERR_AUTH;      /* bad PKCS7 under a valid MAC: treat as auth failure */
        goto done;
    }
    *out = buf;
    *out_len = pt_len;
done:
    e2ee_wipe(okm, sizeof okm);
    e2ee_wipe(tag, sizeof tag);
    return rc;
}

/* --------------------------------------------- header AEAD (Section 4) */

static void header_serialize(const uint8_t dh[32], uint32_t pn, uint32_t n, uint8_t out[40])
{
    memcpy(out, dh, 32);
    out[32] = (uint8_t)(pn >> 24); out[33] = (uint8_t)(pn >> 16);
    out[34] = (uint8_t)(pn >> 8);  out[35] = (uint8_t)pn;
    out[36] = (uint8_t)(n >> 24);  out[37] = (uint8_t)(n >> 16);
    out[38] = (uint8_t)(n >> 8);   out[39] = (uint8_t)n;
}

typedef struct { uint8_t dh[32]; uint32_t pn, n; } dr_header;

static int hencrypt(const uint8_t hk[32], const uint8_t header[40], uint8_t out[E2EE_ENC_HEADER_LEN])
{
    uint8_t okm[64];
    size_t clen = 0;
    int rc = e2ee_hkdf(NULL, 0, hk, 32, INFO(INFO_HDR_KEYS), okm, sizeof okm);
    if (rc == E2EE_OK) rc = e2ee_random(out, 16);                       /* random IV */
    if (rc == E2EE_OK) {
        uint8_t ctbuf[40 + 16];
        rc = e2ee_aes256_cbc_encrypt(okm, out, header, 40, ctbuf, &clen);
        if (rc == E2EE_OK && clen != 48) rc = E2EE_ERR_CRYPTO;
        if (rc == E2EE_OK) {
            memcpy(out + 16, ctbuf, 48);
            e2ee_hmac_sha256(okm + 32, 32, out, 64, out + 64);
        }
        e2ee_wipe(ctbuf, sizeof ctbuf);
    }
    e2ee_wipe(okm, sizeof okm);
    return rc;
}

/* Returns 1 and fills *h on success, 0 on any failure (like Python's None). */
static int hdecrypt(const uint8_t hk[32], const uint8_t *in, size_t in_len, dr_header *h)
{
    uint8_t okm[64], tag[32], pt[64];
    size_t pt_len = 0;
    int ok = 0;
    if (in_len != E2EE_ENC_HEADER_LEN) return 0;
    if (e2ee_hkdf(NULL, 0, hk, 32, INFO(INFO_HDR_KEYS), okm, sizeof okm) != E2EE_OK) goto done;
    e2ee_hmac_sha256(okm + 32, 32, in, in_len - 32, tag);
    if (!e2ee_ct_equal(tag, in + in_len - 32, 32)) goto done;
    if (e2ee_aes256_cbc_decrypt(okm, in, in + 16, in_len - 48, pt, &pt_len) != E2EE_OK) goto done;
    if (pt_len != E2EE_HEADER_LEN) goto done;
    memcpy(h->dh, pt, 32);
    h->pn = ((uint32_t)pt[32] << 24) | ((uint32_t)pt[33] << 16) | ((uint32_t)pt[34] << 8) | pt[35];
    h->n  = ((uint32_t)pt[36] << 24) | ((uint32_t)pt[37] << 16) | ((uint32_t)pt[38] << 8) | pt[39];
    ok = 1;
done:
    e2ee_wipe(okm, sizeof okm);
    e2ee_wipe(tag, sizeof tag);
    e2ee_wipe(pt, sizeof pt);
    return ok;
}

/* ------------------------------------------------------ state helpers */

void dr_wipe(dr_state *st)
{
    if (st == NULL) return;
    if (st->skipped) {
        e2ee_wipe(st->skipped, st->cap_skipped * sizeof *st->skipped);
        free(st->skipped);
    }
    e2ee_wipe(st, sizeof *st);
}

int dr_clone(dr_state *dst, const dr_state *src)
{
    *dst = *src;
    dst->skipped = NULL;
    dst->cap_skipped = 0;
    if (src->n_skipped == 0) { dst->n_skipped = 0; return E2EE_OK; }
    dst->skipped = malloc(src->n_skipped * sizeof *dst->skipped);
    if (dst->skipped == NULL) { dr_wipe(dst); return E2EE_ERR_NOMEM; }
    memcpy(dst->skipped, src->skipped, src->n_skipped * sizeof *dst->skipped);
    dst->cap_skipped = src->n_skipped;
    return E2EE_OK;
}

static void skipped_remove(dr_state *st, size_t i)
{
    e2ee_wipe(&st->skipped[i], sizeof st->skipped[i]);
    memmove(&st->skipped[i], &st->skipped[i + 1], (st->n_skipped - i - 1) * sizeof *st->skipped);
    st->n_skipped--;
    e2ee_wipe(&st->skipped[st->n_skipped], sizeof *st->skipped);
}

int dr_skipped_push(dr_state *st, const uint8_t hk[32], uint32_t n, const uint8_t mk[32])
{
    /* Same (HK, n) key already present: overwrite (Python dict semantics). */
    for (size_t i = 0; i < st->n_skipped; i++) {
        if (st->skipped[i].n == n && memcmp(st->skipped[i].hk, hk, 32) == 0) {
            memcpy(st->skipped[i].mk, mk, 32);
            return E2EE_OK;
        }
    }
    if (st->n_skipped >= E2EE_MAX_SKIPPED_TOTAL) skipped_remove(st, 0);   /* evict oldest */
    if (st->n_skipped == st->cap_skipped) {
        /* Grow without realloc so the old buffer can be wiped. */
        size_t ncap = st->cap_skipped ? st->cap_skipped * 2 : 16;
        if (ncap > E2EE_MAX_SKIPPED_TOTAL) ncap = E2EE_MAX_SKIPPED_TOTAL;
        dr_skipped *nb = malloc(ncap * sizeof *nb);
        if (nb == NULL) return E2EE_ERR_NOMEM;
        if (st->skipped) {
            memcpy(nb, st->skipped, st->n_skipped * sizeof *nb);
            e2ee_wipe(st->skipped, st->cap_skipped * sizeof *nb);
            free(st->skipped);
        }
        st->skipped = nb;
        st->cap_skipped = ncap;
    }
    dr_skipped *e = &st->skipped[st->n_skipped++];
    memcpy(e->hk, hk, 32);
    e->n = n;
    memcpy(e->mk, mk, 32);
    return E2EE_OK;
}

/* ----------------------------------------------------------- init */

int dr_init_alice(dr_state *st, const uint8_t sk[32], const uint8_t bob_pub[32],
                  const uint8_t hka[32], const uint8_t nhkb[32])
{
    uint8_t dh_out[32];
    memset(st, 0, sizeof *st);
    int rc = e2ee_x25519_keygen(st->dhs_priv, st->dhs_pub);
    if (rc != E2EE_OK) goto fail;
    memcpy(st->dhr, bob_pub, 32); st->has_dhr = 1;
    rc = e2ee_x25519(st->dhs_priv, st->dhr, dh_out);
    if (rc != E2EE_OK) goto fail;
    rc = kdf_rk_he(sk, dh_out, st->rk, st->cks, st->nhks);
    e2ee_wipe(dh_out, sizeof dh_out);
    if (rc != E2EE_OK) goto fail;
    st->has_cks = st->has_nhks = 1;
    memcpy(st->hks, hka, 32);   st->has_hks = 1;
    memcpy(st->nhkr, nhkb, 32); st->has_nhkr = 1;
    return E2EE_OK;
fail:
    e2ee_wipe(dh_out, sizeof dh_out);
    dr_wipe(st);
    return rc;
}

int dr_init_bob(dr_state *st, const uint8_t sk[32], const uint8_t bob_priv[32],
                const uint8_t hka[32], const uint8_t nhkb[32])
{
    memset(st, 0, sizeof *st);
    memcpy(st->dhs_priv, bob_priv, 32);
    e2ee_x25519_pub(st->dhs_priv, st->dhs_pub);
    memcpy(st->rk, sk, 32);
    memcpy(st->nhks, nhkb, 32); st->has_nhks = 1;
    memcpy(st->nhkr, hka, 32);  st->has_nhkr = 1;
    return E2EE_OK;
}

/* ----------------------------------------------------------- encrypt */

int dr_encrypt(dr_state *st, const uint8_t *pt, size_t pt_len, const uint8_t address[32],
               uint8_t enc_header_out[E2EE_ENC_HEADER_LEN],
               uint8_t **ct_out, size_t *ct_len, uint8_t next_address[32])
{
    uint8_t next_ck[32], mk[32], header[40], ad[4 + E2EE_ENC_HEADER_LEN];
    uint8_t *ct = NULL;
    size_t clen = 0;
    int rc;

    if (!st->has_cks || !st->has_hks) return E2EE_ERR_STATE;
    if (st->ns == UINT32_MAX) return E2EE_ERR_STATE;     /* header n is 32-bit */

    kdf_ck(st->cks, next_ck, mk);
    header_serialize(st->dhs_pub, st->pn, st->ns, header);
    rc = hencrypt(st->hks, header, enc_header_out);
    if (rc != E2EE_OK) goto done;
    build_ad(enc_header_out, ad);
    rc = msg_encrypt(mk, pt, pt_len, ad, sizeof ad, &ct, &clen);
    if (rc != E2EE_OK) goto done;
    rc = e2ee_derive_next_address(mk, address, next_address);
    if (rc != E2EE_OK) { e2ee_wipe(ct, clen); free(ct); goto done; }

    /* commit */
    memcpy(st->cks, next_ck, 32);
    st->ns++;
    *ct_out = ct;
    *ct_len = clen;
done:
    e2ee_wipe(next_ck, sizeof next_ck);
    e2ee_wipe(mk, sizeof mk);
    e2ee_wipe(header, sizeof header);
    return rc;
}

/* ----------------------------------------------------------- decrypt */

static int skip_message_keys(dr_state *st, uint32_t until)
{
    uint8_t mk[32];
    if ((uint64_t)st->nr + E2EE_MAX_SKIP < (uint64_t)until) return E2EE_ERR_SKIP;
    if (!st->has_ckr) return E2EE_OK;
    if (!st->has_hkr) return E2EE_ERR_STATE;
    while (st->nr < until) {
        kdf_ck(st->ckr, st->ckr, mk);
        int rc = dr_skipped_push(st, st->hkr, st->nr, mk);
        e2ee_wipe(mk, sizeof mk);
        if (rc != E2EE_OK) return rc;
        st->nr++;
    }
    return E2EE_OK;
}

static int dh_ratchet(dr_state *st, const dr_header *h)
{
    uint8_t dh_out[32];
    int rc;
    st->pn = st->ns;
    st->ns = 0;
    st->nr = 0;
    memcpy(st->hks, st->nhks, 32); st->has_hks = st->has_nhks;
    memcpy(st->hkr, st->nhkr, 32); st->has_hkr = st->has_nhkr;
    memcpy(st->dhr, h->dh, 32);    st->has_dhr = 1;
    rc = e2ee_x25519(st->dhs_priv, st->dhr, dh_out);
    if (rc != E2EE_OK) goto done;
    rc = kdf_rk_he(st->rk, dh_out, st->rk, st->ckr, st->nhkr);
    if (rc != E2EE_OK) goto done;
    st->has_ckr = st->has_nhkr = 1;
    rc = e2ee_x25519_keygen(st->dhs_priv, st->dhs_pub);
    if (rc != E2EE_OK) goto done;
    rc = e2ee_x25519(st->dhs_priv, st->dhr, dh_out);
    if (rc != E2EE_OK) goto done;
    rc = kdf_rk_he(st->rk, dh_out, st->rk, st->cks, st->nhks);
    if (rc != E2EE_OK) goto done;
    st->has_cks = st->has_nhks = 1;
done:
    e2ee_wipe(dh_out, sizeof dh_out);
    return rc;
}

int dr_decrypt(dr_state *st, const uint8_t *enc_header, size_t enc_header_len,
               const uint8_t *ct, size_t ct_len, const uint8_t address[32],
               uint8_t **pt_out, size_t *pt_len, uint8_t next_address[32])
{
    uint8_t mk[32], ad[4 + E2EE_ENC_HEADER_LEN];
    dr_header h;
    int rc;

    if (enc_header_len != E2EE_ENC_HEADER_LEN) return E2EE_ERR_FORMAT;
    if (ct_len < E2EE_AES_BLOCK + E2EE_MAC_LEN || (ct_len - E2EE_MAC_LEN) % E2EE_AES_BLOCK)
        return E2EE_ERR_FORMAT;
    build_ad(enc_header, ad);

    /* 1. TrySkippedMessageKeysHE: the header must decrypt under the stored HK
          and carry the stored n. Results are cached per run of equal HKs. */
    {
        const uint8_t *last_hk = NULL;
        int last_ok = 0;
        dr_header last_h;
        for (size_t i = 0; i < st->n_skipped; i++) {
            dr_skipped *e = &st->skipped[i];
            if (last_hk == NULL || memcmp(last_hk, e->hk, 32) != 0) {
                last_ok = hdecrypt(e->hk, enc_header, enc_header_len, &last_h);
                last_hk = e->hk;
            }
            if (last_ok && last_h.n == e->n) {
                memcpy(mk, e->mk, 32);
                skipped_remove(st, i);
                rc = msg_decrypt(mk, ct, ct_len, ad, sizeof ad, pt_out, pt_len);
                if (rc == E2EE_OK) {
                    rc = e2ee_derive_next_address(mk, address, next_address);
                    if (rc != E2EE_OK) {
                        e2ee_wipe(*pt_out, *pt_len); free(*pt_out); *pt_out = NULL;
                    }
                }
                e2ee_wipe(mk, sizeof mk);
                e2ee_wipe(&last_h, sizeof last_h);
                return rc;
            }
        }
        e2ee_wipe(&last_h, sizeof last_h);
    }

    /* 2. DecryptHeader: HKr -> same chain; NHKr -> DH ratchet step. */
    int do_ratchet;
    if (st->has_hkr && hdecrypt(st->hkr, enc_header, enc_header_len, &h)) {
        do_ratchet = 0;
    } else if (st->has_nhkr && hdecrypt(st->nhkr, enc_header, enc_header_len, &h)) {
        do_ratchet = 1;
    } else {
        return E2EE_ERR_AUTH;
    }

    if (do_ratchet) {
        rc = skip_message_keys(st, h.pn);
        if (rc != E2EE_OK) goto done;
        rc = dh_ratchet(st, &h);
        if (rc != E2EE_OK) goto done;
    }
    rc = skip_message_keys(st, h.n);
    if (rc != E2EE_OK) goto done;
    if (!st->has_ckr) { rc = E2EE_ERR_STATE; goto done; }
    if (st->nr == UINT32_MAX) { rc = E2EE_ERR_STATE; goto done; }
    kdf_ck(st->ckr, st->ckr, mk);
    st->nr++;
    rc = msg_decrypt(mk, ct, ct_len, ad, sizeof ad, pt_out, pt_len);
    if (rc == E2EE_OK) {
        rc = e2ee_derive_next_address(mk, address, next_address);
        if (rc != E2EE_OK) { e2ee_wipe(*pt_out, *pt_len); free(*pt_out); *pt_out = NULL; }
    }
done:
    e2ee_wipe(mk, sizeof mk);
    e2ee_wipe(&h, sizeof h);
    return rc;
}
