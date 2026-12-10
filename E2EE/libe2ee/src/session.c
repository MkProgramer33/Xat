/* Public session API: invites (bootstrap as in the Python reference), PBB addresses,
   Padmé + ratchet encrypt, transactional decrypt. */
#include <stdlib.h>
#include <string.h>
#include "e2ee_internal.h"

#define INVITE_VERSION 0x01

static const char INFO_ADDR_KEY[] = "PBB Protocol Address Key";
static const char INFO_A2B[]      = "PBB Protocol Address A to B";
static const char INFO_B2A[]      = "PBB Protocol Address B to A";
#define INFO(x) (const uint8_t *)(x), (sizeof(x) - 1)

e2ee_session *e2ee_session_alloc(void)
{
    return calloc(1, sizeof(e2ee_session));
}

void e2ee_session_free(e2ee_session *s)
{
    if (s == NULL) return;
    dr_wipe(&s->dr);
    e2ee_wipe(s, sizeof *s);
    free(s);
}

void e2ee_buffer_free(uint8_t *buf, size_t len)
{
    if (buf == NULL) return;
    e2ee_wipe(buf, len);
    free(buf);
}

/* K_addr = HKDF(SK, salt=None, "PBB Protocol Address Key");
   A->B / B->A = HKDF(K_addr, salt=None, "PBB Protocol Address A to B" / "B to A"). */
int e2ee_initial_addresses(const uint8_t sk[32], uint8_t a2b[32], uint8_t b2a[32])
{
    uint8_t k_addr[32];
    int rc = e2ee_hkdf(NULL, 0, sk, 32, INFO(INFO_ADDR_KEY), k_addr, 32);
    if (rc == E2EE_OK) rc = e2ee_hkdf(NULL, 0, k_addr, 32, INFO(INFO_A2B), a2b, 32);
    if (rc == E2EE_OK) rc = e2ee_hkdf(NULL, 0, k_addr, 32, INFO(INFO_B2A), b2a, 32);
    e2ee_wipe(k_addr, sizeof k_addr);
    return rc;
}

int e2ee_invite_create(uint8_t invite_out[E2EE_INVITE_LEN], e2ee_session **out)
{
    uint8_t secrets[96];          /* SK || HKa || NHKb */
    uint8_t bob_priv[32], bob_pub[32];
    e2ee_session *s = NULL;
    int rc;

    if (invite_out == NULL || out == NULL) return E2EE_ERR_ARG;
    *out = NULL;
    rc = e2ee_random(secrets, sizeof secrets);
    if (rc == E2EE_OK) rc = e2ee_x25519_keygen(bob_priv, bob_pub);
    if (rc != E2EE_OK) goto done;
    s = e2ee_session_alloc();
    if (s == NULL) { rc = E2EE_ERR_NOMEM; goto done; }
    s->initiator = 0;
    rc = dr_init_bob(&s->dr, secrets, bob_priv, secrets + 32, secrets + 64);
    if (rc != E2EE_OK) goto done;
    /* Bob (inviter) sends on B->A and receives on A->B. */
    rc = e2ee_initial_addresses(secrets, s->recv_addr, s->send_addr);
    if (rc != E2EE_OK) goto done;

    invite_out[0] = INVITE_VERSION;
    memcpy(invite_out + 1, secrets, 96);
    memcpy(invite_out + 97, bob_pub, 32);
    *out = s;
    s = NULL;
done:
    e2ee_session_free(s);
    e2ee_wipe(secrets, sizeof secrets);
    e2ee_wipe(bob_priv, sizeof bob_priv);
    return rc;
}

int e2ee_invite_accept(const uint8_t *invite, size_t invite_len, e2ee_session **out)
{
    e2ee_session *s;
    int rc;
    if (invite == NULL || out == NULL) return E2EE_ERR_ARG;
    *out = NULL;
    if (invite_len != E2EE_INVITE_LEN || invite[0] != INVITE_VERSION) return E2EE_ERR_FORMAT;
    s = e2ee_session_alloc();
    if (s == NULL) return E2EE_ERR_NOMEM;
    s->initiator = 1;
    const uint8_t *sk = invite + 1, *hka = invite + 33, *nhkb = invite + 65, *bob_pub = invite + 97;
    rc = dr_init_alice(&s->dr, sk, bob_pub, hka, nhkb);
    /* Alice (joiner) sends on A->B and receives on B->A. */
    if (rc == E2EE_OK) rc = e2ee_initial_addresses(sk, s->send_addr, s->recv_addr);
    if (rc != E2EE_OK) { e2ee_session_free(s); return rc; }
    *out = s;
    return E2EE_OK;
}

int e2ee_session_is_initiator(const e2ee_session *s)
{
    return s != NULL && s->initiator ? 1 : 0;
}

int e2ee_session_can_send(const e2ee_session *s)
{
    return s != NULL && s->dr.has_cks && s->dr.has_hks ? 1 : 0;
}

int e2ee_session_send_address(const e2ee_session *s, uint8_t out[E2EE_ADDR_LEN])
{
    if (s == NULL || out == NULL) return E2EE_ERR_ARG;
    memcpy(out, s->send_addr, E2EE_ADDR_LEN);
    return E2EE_OK;
}

int e2ee_session_recv_address(const e2ee_session *s, uint8_t out[E2EE_ADDR_LEN])
{
    if (s == NULL || out == NULL) return E2EE_ERR_ARG;
    memcpy(out, s->recv_addr, E2EE_ADDR_LEN);
    return E2EE_OK;
}

int e2ee_encrypt(e2ee_session *s, const uint8_t *pt, size_t pt_len,
                 uint8_t **header_out, size_t *header_len,
                 uint8_t **ct_out, size_t *ct_len,
                 uint8_t address_used[E2EE_ADDR_LEN], uint8_t next_address[E2EE_ADDR_LEN])
{
    uint8_t *padded = NULL, *hdr = NULL, *ct = NULL;
    size_t padded_len, clen = 0;
    uint8_t next[E2EE_ADDR_LEN];
    int rc;

    if (s == NULL || (pt == NULL && pt_len) || header_out == NULL || header_len == NULL ||
        ct_out == NULL || ct_len == NULL || address_used == NULL || next_address == NULL)
        return E2EE_ERR_ARG;
    *header_out = NULL; *ct_out = NULL; *header_len = 0; *ct_len = 0;
    if (pt_len > E2EE_MAX_PLAINTEXT) return E2EE_ERR_ARG;
    if (!e2ee_session_can_send(s)) return E2EE_ERR_STATE;

    padded_len = e2ee_pad_len(pt_len);
    padded = malloc(padded_len);
    hdr = malloc(E2EE_ENC_HEADER_LEN);
    if (padded == NULL || hdr == NULL) { rc = E2EE_ERR_NOMEM; goto done; }
    rc = e2ee_pad(pt, pt_len, padded, padded_len);
    if (rc != E2EE_OK) goto done;
    rc = dr_encrypt(&s->dr, padded, padded_len, s->send_addr, hdr, &ct, &clen, next);
    if (rc != E2EE_OK) goto done;

    memcpy(address_used, s->send_addr, E2EE_ADDR_LEN);
    memcpy(next_address, next, E2EE_ADDR_LEN);
    *header_out = hdr; *header_len = E2EE_ENC_HEADER_LEN; hdr = NULL;
    *ct_out = ct;      *ct_len = clen;
done:
    e2ee_buffer_free(padded, padded ? padded_len : 0);
    free(hdr);
    e2ee_wipe(next, sizeof next);
    return rc;
}

int e2ee_commit_send(e2ee_session *s, const uint8_t next_address[E2EE_ADDR_LEN])
{
    if (s == NULL || next_address == NULL) return E2EE_ERR_ARG;
    memcpy(s->send_addr, next_address, E2EE_ADDR_LEN);
    return E2EE_OK;
}

int e2ee_decrypt(e2ee_session *s, const uint8_t *header, size_t header_len,
                 const uint8_t *ct, size_t ct_len, uint8_t **pt_out, size_t *pt_len)
{
    dr_state tmp;
    uint8_t *padded = NULL, *res = NULL;
    size_t padded_len = 0, data_len = 0;
    const uint8_t *data = NULL;
    uint8_t next[E2EE_ADDR_LEN];
    int rc;

    if (s == NULL || header == NULL || ct == NULL || pt_out == NULL || pt_len == NULL)
        return E2EE_ERR_ARG;
    *pt_out = NULL; *pt_len = 0;

    /* Snapshot: all ratchet mutations happen on a deep copy, committed only on success. */
    rc = dr_clone(&tmp, &s->dr);
    if (rc != E2EE_OK) return rc;
    rc = dr_decrypt(&tmp, header, header_len, ct, ct_len, s->recv_addr, &padded, &padded_len, next);
    if (rc != E2EE_OK) goto fail;
    rc = e2ee_unpad(padded, padded_len, &data, &data_len);
    if (rc != E2EE_OK) goto fail;
    res = malloc(data_len ? data_len : 1);
    if (res == NULL) { rc = E2EE_ERR_NOMEM; goto fail; }
    if (data_len) memcpy(res, data, data_len);

    /* commit */
    dr_wipe(&s->dr);
    s->dr = tmp;
    memcpy(s->recv_addr, next, E2EE_ADDR_LEN);
    e2ee_buffer_free(padded, padded_len);
    e2ee_wipe(next, sizeof next);
    *pt_out = res;
    *pt_len = data_len;
    return E2EE_OK;
fail:
    dr_wipe(&tmp);
    e2ee_buffer_free(padded, padded_len);
    e2ee_wipe(next, sizeof next);
    return rc;
}

const char *e2ee_strerror(int code)
{
    switch (code) {
    case E2EE_OK:         return "success";
    case E2EE_ERR_ARG:    return "invalid argument";
    case E2EE_ERR_AUTH:   return "authentication failed (header or message)";
    case E2EE_ERR_NOMEM:  return "out of memory";
    case E2EE_ERR_STATE:  return "invalid session state for this operation";
    case E2EE_ERR_SKIP:   return "too many skipped messages (MAX_SKIP exceeded)";
    case E2EE_ERR_FORMAT: return "malformed input";
    case E2EE_ERR_RNG:    return "secure random generator failed";
    case E2EE_ERR_CRYPTO: return "cryptographic primitive failed";
    default:              return "unknown error";
    }
}
