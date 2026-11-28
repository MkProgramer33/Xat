/*
 * libe2ee DAG — the Public Bulletin Board as a DAG of proof-of-work notes,
 * hash-compatible with the Python node (E2EE/dag/note.py + dag.py).
 *
 * A note is {"content","parents","nonce","timestamp","pubkey"}. Its identity is
 *   sha256_hex(json.dumps({"content","parents"(sorted),"nonce","timestamp","pubkey"},
 *                         sort_keys=True, separators=(",",":"), ensure_ascii=False).encode())
 * and it is valid only if that hex hash starts with `difficulty` '0' characters.
 *
 * Validation of remote notes (stricter than Python, which does not validate at all):
 *   content   : JSON string, valid UTF-8, <= 64 KiB of UTF-8 (lone surrogates rejected)
 *   parents   : array (missing = []) of <= 8 distinct 64-char LOWERCASE hex strings
 *   nonce     : JSON integer literal in int64 range (missing = 0, like Note.from_dict)
 *   timestamp : JSON integer literal in int64 range (required)
 *   pubkey    : null / missing, or a 64-char LOWERCASE hex string (the PBB address)
 *   unknown fields are ignored; a known field appearing twice is rejected.
 *
 * Error codes are the e2ee_result values from e2ee.h:
 *   E2EE_ERR_ARG    bad argument (NULL, bad difficulty, bad local content/pubkey)
 *   E2EE_ERR_FORMAT malformed JSON or a field of the wrong type/size
 *   E2EE_ERR_AUTH   hash does not meet the proof-of-work target, or does not match the
 *                   hash it was announced under ({"notes":{hash:note}} key)
 *   E2EE_ERR_NOMEM, E2EE_ERR_RNG, E2EE_ERR_STATE (nonce space exhausted)
 *
 * Output JSON is compact, deterministic, and UTF-8 (non-ASCII is emitted raw, escaping
 * follows Python's json.dumps(ensure_ascii=False)). Note and inventory listings are in
 * insertion order. Returned strings are released with e2ee_string_free.
 *
 * NOT THREAD-SAFE: the caller must serialize all access to one e2ee_dag (Swift: actor/lock).
 */
#ifndef E2EE_DAG_H
#define E2EE_DAG_H

#include <stdint.h>
#include <stddef.h>
#include "e2ee.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct e2ee_dag e2ee_dag;

#define E2EE_DAG_HASH_HEX     64            /* hex chars, buffers are 65 bytes incl. NUL */
#define E2EE_DAG_MAX_CONTENT  (64 * 1024)   /* bytes of UTF-8 */
#define E2EE_DAG_MAX_PARENTS  8
#define E2EE_DAG_K            2             /* parents picked by e2ee_dag_add_local */
#define E2EE_DAG_MAX_DIFFICULTY 64

/* difficulty = leading hex zeros (the Python node uses 3); 0..64. */
E2EE_API int  e2ee_dag_create(unsigned difficulty, e2ee_dag **out);
E2EE_API void e2ee_dag_free(e2ee_dag *d);                       /* NULL-safe */

/* Picks parents (uniform random among tips without replacement, k=2, fewer if fewer tips,
   [] if the DAG has no tips), builds the note with content (NUL-terminated UTF-8),
   pubkey (NULL or 64 lowercase hex) and timestamp, mines the nonce (from 0, like
   NoteDAG.mine) and inserts it. Outputs (each may be NULL) the note as compact JSON
   {"content","parents","nonce","timestamp","pubkey"} (Note.to_dict shape) and its hash. */
E2EE_API int  e2ee_dag_add_local(e2ee_dag *d, const char *content, const char *pubkey,
                                 int64_t timestamp, char **note_json_out, char hash_out[65]);

/* Validates and inserts one remote note given as a JSON object. Idempotent: E2EE_OK if
   inserted or already present. Unknown parents are allowed (see missing_parents).
   hash_out may be NULL. */
E2EE_API int  e2ee_dag_insert_json(e2ee_dag *d, const char *note_json, char hash_out[65]);

/* Bulk insert of {"notes":{hash:note,...}} (Python /getnotesjson shape; a key that is not
   the note's real hash makes that note rejected) or {"notes":[note,...]}.
   Returns the number of NEW notes inserted (>= 0; already-present notes are neither
   inserted nor rejected) or a negative error if the envelope itself is malformed.
   Invalid notes are skipped and counted in *rejected (may be NULL). */
E2EE_API int  e2ee_dag_insert_many_json(e2ee_dag *d, const char *json, int *rejected);

E2EE_API int    e2ee_dag_has(const e2ee_dag *d, const char *hash_hex);  /* 1 present, 0 otherwise */
E2EE_API size_t e2ee_dag_count(const e2ee_dag *d);
E2EE_API size_t e2ee_dag_tip_count(const e2ee_dag *d);

/* {"hashes":[...]} of all notes, insertion order. */
E2EE_API int  e2ee_dag_inventory_json(const e2ee_dag *d, char **out);
/* {"notes":{hash:note}} like Python /getnotesjson; pubkey_filter (nullable) keeps only
   notes whose pubkey equals it (notes with a null pubkey never match a filter). */
E2EE_API int  e2ee_dag_notes_json(const e2ee_dag *d, const char *pubkey_filter, char **out);
/* Input {"hashes":[...]} (strings; malformed or unknown hashes are simply not found),
   output {"notes":{hash:note}} for the distinct hashes found, sorted by hash. */
E2EE_API int  e2ee_dag_get_notes_json(const e2ee_dag *d, const char *hashes_json, char **out);
/* {"hashes":[...]} referenced as parents but absent, sorted. */
E2EE_API int  e2ee_dag_missing_parents_json(const e2ee_dag *d, char **out);

/* Persistence: {"version":1,"difficulty":D,"notes":[note,...]} in insertion order. */
E2EE_API int  e2ee_dag_serialize(const e2ee_dag *d, char **out);
/* Accepts e2ee_dag_serialize output, and Python NoteDAG.to_json output
   ({"notes":{hash:note}}). Every note is re-validated against `difficulty`;
   any invalid note fails the whole load (E2EE_ERR_FORMAT / E2EE_ERR_AUTH). */
E2EE_API int  e2ee_dag_deserialize(const char *json, unsigned difficulty, e2ee_dag **out);

E2EE_API void e2ee_string_free(char *s);                         /* NULL-safe */

#ifdef __cplusplus
}
#endif

#endif /* E2EE_DAG_H */
