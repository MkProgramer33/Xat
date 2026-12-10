/*
 * libe2ee — C port of the TFG Python E2EE client crypto.
 *
 * Double Ratchet (Signal spec rev. 4, header-encryption variant) over a
 * Public Bulletin Board (PBB) whose per-message addresses are derived from
 * the message keys, plus Padmé length padding. Byte-compatible with the TFG's
 * Python reference ratchet (not part of this repository); padding as in
 * E2EE/fingerprinting/fingerprint.py.
 *
 * NOT AUDITED. Sessions are NOT thread-safe: serialize access per session.
 */
#ifndef E2EE_H
#define E2EE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define E2EE_API __attribute__((visibility("default")))
#else
#  define E2EE_API
#endif

#define E2EE_ADDR_LEN 32
#define E2EE_INVITE_LEN 129   /* 1 version byte (0x01) || SK(32) || HKa(32) || NHKb(32) || bob_pub(32) */

typedef enum { E2EE_OK=0, E2EE_ERR_ARG=-1, E2EE_ERR_AUTH=-2, E2EE_ERR_NOMEM=-3, E2EE_ERR_STATE=-4,
               E2EE_ERR_SKIP=-5, E2EE_ERR_FORMAT=-6, E2EE_ERR_RNG=-7, E2EE_ERR_CRYPTO=-8 } e2ee_result;

typedef struct e2ee_session e2ee_session;

/* Inviter = Bob role (init_bob). Generates SK, HKa, NHKb and Bob's X25519 pair. */
E2EE_API int  e2ee_invite_create(uint8_t invite_out[E2EE_INVITE_LEN], e2ee_session **out);
/* Joiner = Alice role (init_alice, header_encryption=True). */
E2EE_API int  e2ee_invite_accept(const uint8_t *invite, size_t invite_len, e2ee_session **out);
E2EE_API void e2ee_session_free(e2ee_session *s);                 /* zeroizes, NULL-safe */
E2EE_API int  e2ee_session_is_initiator(const e2ee_session *s);   /* 1 = Alice/joiner, 0 = Bob/inviter */
E2EE_API int  e2ee_session_can_send(const e2ee_session *s);       /* 0 while CKs is NULL (Bob before first receive) */
E2EE_API int  e2ee_session_send_address(const e2ee_session *s, uint8_t out[E2EE_ADDR_LEN]);
E2EE_API int  e2ee_session_recv_address(const e2ee_session *s, uint8_t out[E2EE_ADDR_LEN]);
/* Pads plaintext with Padmé, encrypts with the ratchet at the CURRENT send address.
   Ratchet state advances; the send address does NOT: commit it with e2ee_commit_send once the
   note is stored or posted.
   Outputs malloc'd buffers to be released with e2ee_buffer_free. */
E2EE_API int  e2ee_encrypt(e2ee_session *s, const uint8_t *pt, size_t pt_len,
                           uint8_t **header_out, size_t *header_len,
                           uint8_t **ct_out, size_t *ct_len,
                           uint8_t address_used[E2EE_ADDR_LEN], uint8_t next_address[E2EE_ADDR_LEN]);
E2EE_API int  e2ee_commit_send(e2ee_session *s, const uint8_t next_address[E2EE_ADDR_LEN]);
/* Decrypts a message read at the CURRENT recv address, unpads, and on success advances recv address.
   MUST be transactional: on any failure the session state is unchanged (snapshot/rollback). */
E2EE_API int  e2ee_decrypt(e2ee_session *s, const uint8_t *header, size_t header_len,
                           const uint8_t *ct, size_t ct_len, uint8_t **pt_out, size_t *pt_len);
/* Versioned binary serialization of the full state (incl. skipped keys) for persistence. */
E2EE_API int  e2ee_session_serialize(const e2ee_session *s, uint8_t **out, size_t *out_len);
E2EE_API int  e2ee_session_deserialize(const uint8_t *in, size_t in_len, e2ee_session **out);
E2EE_API void e2ee_buffer_free(uint8_t *buf, size_t len);         /* zeroize + free, NULL-safe */
E2EE_API const char *e2ee_strerror(int code);

#ifdef __cplusplus
}
#endif

#endif /* E2EE_H */
