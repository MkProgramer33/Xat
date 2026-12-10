/* Internal declarations shared by the libe2ee translation units and the C tests.
   Nothing here is part of the public ABI (symbols are hidden in the dylib). */
#ifndef E2EE_INTERNAL_H
#define E2EE_INTERNAL_H

#include <stdint.h>
#include <stddef.h>
#include "e2ee.h"

#define E2EE_KEY_LEN      32
#define E2EE_HASH_LEN     32
#define E2EE_MAC_LEN      32
#define E2EE_AES_BLOCK    16
#define E2EE_HEADER_LEN   40             /* dh(32) || pn(4 BE) || n(4 BE) */
#define E2EE_ENC_HEADER_LEN (16 + 48 + 32) /* iv || AES-CBC(PKCS7(header)) || tag = 96 */
#define E2EE_MAX_SKIP     1000u          /* as DoubleRatchet.MAX_SKIP in the Python reference */
#define E2EE_MAX_SKIPPED_TOTAL 2000u     /* local cap on stored skipped keys (oldest evicted) */
#define E2EE_MAX_PLAINTEXT ((size_t)64 * 1024 * 1024)

/* ---------------- primitives.c ---------------- */
int  e2ee_random(uint8_t *buf, size_t len);              /* E2EE_OK / E2EE_ERR_RNG */
void e2ee_wipe(void *p, size_t len);
int  e2ee_ct_equal(const uint8_t *a, const uint8_t *b, size_t len); /* 1 if equal */
void e2ee_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void e2ee_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len, uint8_t out[32]);
/* HMAC-SHA256(key, a || b) without concatenating. */
void e2ee_hmac_sha256_2(const uint8_t *key, size_t key_len,
                        const uint8_t *a, size_t a_len,
                        const uint8_t *b, size_t b_len, uint8_t out[32]);
/* RFC 5869 HKDF-SHA256. salt == NULL means HashLen zero bytes (like Python salt=None).
   out_len <= 255*32. Returns E2EE_OK / E2EE_ERR_ARG. */
int  e2ee_hkdf(const uint8_t *salt, size_t salt_len,
               const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len,
               uint8_t *out, size_t out_len);
/* AES-256-CBC with PKCS#7. Output buffer must hold in_len + 16 bytes. */
int  e2ee_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                             const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len);
int  e2ee_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                             const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len);
/* X25519 (Monocypher). */
int  e2ee_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);
void e2ee_x25519_pub(const uint8_t priv[32], uint8_t pub[32]);
/* Fails with E2EE_ERR_CRYPTO on an all-zero shared secret (Python `cryptography` raises there). */
int  e2ee_x25519(const uint8_t priv[32], const uint8_t pub[32], uint8_t out[32]);

/* ---------------- padme.c ---------------- */
uint64_t e2ee_padme_size(uint64_t length);
size_t   e2ee_pad_len(size_t data_len);
/* out must hold e2ee_pad_len(data_len) bytes. */
int      e2ee_pad(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len);
/* Returns a view into padded: *data = padded + 4, *data_len = declared length. */
int      e2ee_unpad(const uint8_t *padded, size_t padded_len, const uint8_t **data, size_t *data_len);

/* ---------------- ratchet.c ---------------- */
typedef struct {
    uint8_t  hk[32];
    uint32_t n;
    uint8_t  mk[32];
} dr_skipped;

typedef struct {
    uint8_t  dhs_priv[32], dhs_pub[32];
    uint8_t  dhr[32];  int has_dhr;
    uint8_t  rk[32];
    uint8_t  cks[32];  int has_cks;
    uint8_t  ckr[32];  int has_ckr;
    uint32_t ns, nr, pn;
    uint8_t  hks[32];  int has_hks;
    uint8_t  hkr[32];  int has_hkr;
    uint8_t  nhks[32]; int has_nhks;
    uint8_t  nhkr[32]; int has_nhkr;
    dr_skipped *skipped;
    size_t   n_skipped, cap_skipped;
} dr_state;

int  dr_init_alice(dr_state *st, const uint8_t sk[32], const uint8_t bob_pub[32],
                   const uint8_t hka[32], const uint8_t nhkb[32]);
int  dr_init_bob(dr_state *st, const uint8_t sk[32], const uint8_t bob_priv[32],
                 const uint8_t hka[32], const uint8_t nhkb[32]);
void dr_wipe(dr_state *st);                       /* zeroize + free skipped */
int  dr_clone(dr_state *dst, const dr_state *src);
int  dr_skipped_push(dr_state *st, const uint8_t hk[32], uint32_t n, const uint8_t mk[32]);

/* Encrypt (HE mode). Commits ratchet state only on success.
   enc_header_out: E2EE_ENC_HEADER_LEN bytes. *ct_out is malloc'd (ct || tag). */
int  dr_encrypt(dr_state *st, const uint8_t *pt, size_t pt_len, const uint8_t address[32],
                uint8_t enc_header_out[E2EE_ENC_HEADER_LEN],
                uint8_t **ct_out, size_t *ct_len, uint8_t next_address[32]);
/* Decrypt (HE mode). NOT transactional by itself: callers run it on a clone. */
int  dr_decrypt(dr_state *st, const uint8_t *enc_header, size_t enc_header_len,
                const uint8_t *ct, size_t ct_len, const uint8_t address[32],
                uint8_t **pt_out, size_t *pt_len, uint8_t next_address[32]);

int  e2ee_derive_next_address(const uint8_t mk[32], const uint8_t address[32], uint8_t out[32]);

/* ---------------- session.c ---------------- */
struct e2ee_session {
    int      initiator;      /* 1 = Alice/joiner, 0 = Bob/inviter */
    dr_state dr;
    uint8_t  send_addr[E2EE_ADDR_LEN];
    uint8_t  recv_addr[E2EE_ADDR_LEN];
};

e2ee_session *e2ee_session_alloc(void);
int  e2ee_initial_addresses(const uint8_t sk[32], uint8_t a2b[32], uint8_t b2a[32]);

/* ---------------- dag.c (test hook) ---------------- */
/* Decodes a note JSON object (structural checks only, NO proof-of-work check) and returns
   its canonical bytes (Note.canonical_bytes, malloc'd + NUL-terminated) and sha256 hex. */
int  e2ee_dag_canonical(const char *note_json, char **canon_out, char hash_hex[65]);

#endif
