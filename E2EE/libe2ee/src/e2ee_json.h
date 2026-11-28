/* Strict minimal JSON (RFC 8259) parser + deterministic writer for the DAG module.
   Internal: not part of the public ABI.

   Parser rules (stricter than Python's json.loads where noted):
     - input must be valid UTF-8 inside strings; raw control chars (< 0x20) rejected
     - \u escapes decoded; surrogate pairs combined; LONE surrogates rejected
       (Python accepts them but then cannot .encode("utf-8") the note for hashing)
     - NaN / Infinity rejected; nesting depth <= EJ_MAX_DEPTH
     - numbers: is_int=1 only for integer literals (no '.', no exponent) in int64 range
   Writer escapes strings exactly like Python json.dumps(ensure_ascii=False). */
#ifndef E2EE_JSON_H
#define E2EE_JSON_H

#include <stdint.h>
#include <stddef.h>

#define EJ_MAX_DEPTH 64

typedef enum { EJ_NULL, EJ_FALSE, EJ_TRUE, EJ_NUM, EJ_STR, EJ_ARR, EJ_OBJ } ej_type;

typedef struct ej_value ej_value;
struct ej_value {
    ej_type type;
    char   *str;          /* EJ_STR: decoded UTF-8, NUL-terminated (may contain \0; use len) */
    size_t  len;
    int     is_int;       /* EJ_NUM */
    int64_t i;
    size_t  n, cap;       /* EJ_ARR / EJ_OBJ */
    ej_value **items;
    char  **keys;         /* EJ_OBJ only */
    size_t *key_lens;
};

/* E2EE_OK / E2EE_ERR_FORMAT / E2EE_ERR_NOMEM / E2EE_ERR_ARG */
int  ej_parse(const char *text, size_t len, ej_value **out);
void ej_free(ej_value *v);
/* First value under key in an object (NULL if absent / not an object); *count (nullable)
   receives the number of occurrences of the key. */
const ej_value *ej_get(const ej_value *obj, const char *key, size_t *count);

int ej_utf8_valid(const unsigned char *s, size_t n);   /* 1 if strict UTF-8 */

/* Growable output buffer. On allocation failure `err` is set and further writes are no-ops. */
typedef struct { char *buf; size_t len, cap; int err; } ej_sb;
void   ej_sb_putn(ej_sb *sb, const void *s, size_t n);
void   ej_sb_putc(ej_sb *sb, char c);
void   ej_sb_puts(ej_sb *sb, const char *s);
void   ej_sb_put_i64(ej_sb *sb, int64_t v);
/* "…" with Python json.dumps(ensure_ascii=False) escaping. */
void   ej_sb_put_pystr(ej_sb *sb, const char *s, size_t n);
/* Returns the NUL-terminated buffer (caller frees) or NULL if any write failed. */
char  *ej_sb_take(ej_sb *sb);
void   ej_sb_free(ej_sb *sb);
size_t ej_fmt_i64(int64_t v, char buf[21]);            /* decimal, no NUL; returns length */

#endif /* E2EE_JSON_H */
