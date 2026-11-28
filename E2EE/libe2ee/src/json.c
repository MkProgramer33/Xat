/* Strict minimal JSON parser + Python-compatible writer. See e2ee_json.h. */
#include <stdlib.h>
#include <string.h>
#include "e2ee.h"
#include "e2ee_json.h"

/* ------------------------------------------------------------------ writer */

static int sb_grow(ej_sb *sb, size_t extra)
{
    if (sb->err) return 0;
    if (extra > SIZE_MAX / 4 - sb->len) { sb->err = 1; return 0; }
    size_t need = sb->len + extra + 1;              /* +1: room for the final NUL */
    if (need <= sb->cap) return 1;
    size_t cap = sb->cap ? sb->cap : 256;
    while (cap < need) cap *= 2;
    char *nb = realloc(sb->buf, cap);
    if (!nb) { sb->err = 1; return 0; }
    sb->buf = nb;
    sb->cap = cap;
    return 1;
}

void ej_sb_putn(ej_sb *sb, const void *s, size_t n)
{
    if (!sb_grow(sb, n)) return;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
}

void ej_sb_putc(ej_sb *sb, char c) { ej_sb_putn(sb, &c, 1); }
void ej_sb_puts(ej_sb *sb, const char *s) { ej_sb_putn(sb, s, strlen(s)); }

size_t ej_fmt_i64(int64_t v, char buf[21])
{
    char tmp[21];
    size_t n = 0, o = 0;
    uint64_t m = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
    do { tmp[n++] = (char)('0' + (m % 10)); m /= 10; } while (m);
    if (v < 0) buf[o++] = '-';
    while (n) buf[o++] = tmp[--n];
    return o;
}

void ej_sb_put_i64(ej_sb *sb, int64_t v)
{
    char buf[21];
    ej_sb_putn(sb, buf, ej_fmt_i64(v, buf));
}

/* CPython Modules/_json.c escape_unicode (ensure_ascii=False): only '"', '\\' and
   control characters < 0x20 are escaped; \b \f \n \r \t use the short form, the rest
   \u00xx with lowercase hex. Everything else (incl. 0x7f, U+2028) is copied raw. */
void ej_sb_put_pystr(ej_sb *sb, const char *s, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    ej_sb_putc(sb, '"');
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *esc = NULL;
        char ubuf[6];
        switch (c) {
        case '"':  esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n";  break;
        case '\r': esc = "\\r";  break;
        case '\t': esc = "\\t";  break;
        case '\b': esc = "\\b";  break;
        case '\f': esc = "\\f";  break;
        default:
            if (c >= 0x20) continue;
            ubuf[0] = '\\'; ubuf[1] = 'u'; ubuf[2] = '0'; ubuf[3] = '0';
            ubuf[4] = hx[c >> 4]; ubuf[5] = hx[c & 15];
        }
        ej_sb_putn(sb, s + run, i - run);
        if (esc) ej_sb_puts(sb, esc); else ej_sb_putn(sb, ubuf, 6);
        run = i + 1;
    }
    ej_sb_putn(sb, s + run, n - run);
    ej_sb_putc(sb, '"');
}

char *ej_sb_take(ej_sb *sb)
{
    if (!sb_grow(sb, 0)) { ej_sb_free(sb); return NULL; }
    sb->buf[sb->len] = '\0';
    char *r = sb->buf;
    sb->buf = NULL;
    sb->len = sb->cap = 0;
    return r;
}

void ej_sb_free(ej_sb *sb)
{
    free(sb->buf);
    sb->buf = NULL;
    sb->len = sb->cap = 0;
    sb->err = 0;
}

/* ------------------------------------------------------------------ UTF-8 */

/* Length of the strict UTF-8 sequence starting at s[0] (Unicode Table 3-7), 0 if invalid. */
static size_t utf8_seq(const unsigned char *s, size_t avail)
{
    unsigned char c = s[0];
    if (c < 0x80) return 1;
    size_t n;
    unsigned char lo = 0x80, hi = 0xBF;
    if (c >= 0xC2 && c <= 0xDF) n = 2;
    else if (c == 0xE0) { n = 3; lo = 0xA0; }
    else if (c == 0xED) { n = 3; hi = 0x9F; }                 /* no UTF-16 surrogates */
    else if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) n = 3;
    else if (c == 0xF0) { n = 4; lo = 0x90; }
    else if (c >= 0xF1 && c <= 0xF3) n = 4;
    else if (c == 0xF4) { n = 4; hi = 0x8F; }                 /* <= U+10FFFF */
    else return 0;
    if (avail < n) return 0;
    if (s[1] < lo || s[1] > hi) return 0;
    for (size_t k = 2; k < n; k++)
        if (s[k] < 0x80 || s[k] > 0xBF) return 0;
    return n;
}

int ej_utf8_valid(const unsigned char *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        size_t k = utf8_seq(s + i, n - i);
        if (!k) return 0;
        i += k;
    }
    return 1;
}

/* ------------------------------------------------------------------ parser */

typedef struct { const unsigned char *p, *end; int depth; int nomem; } ej_parser;

static void skip_ws(ej_parser *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

void ej_free(ej_value *v)
{
    if (!v) return;
    free(v->str);
    for (size_t i = 0; i < v->n; i++) {
        ej_free(v->items[i]);
        if (v->keys) free(v->keys[i]);
    }
    free(v->items);
    free(v->keys);
    free(v->key_lens);
    free(v);
}

static int hex4(const unsigned char *p, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned c = p[i], d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static void put_utf8(ej_sb *sb, unsigned cp)
{
    char b[4];
    size_t n;
    if (cp < 0x80) { b[0] = (char)cp; n = 1; }
    else if (cp < 0x800) { b[0] = (char)(0xC0 | (cp >> 6)); b[1] = (char)(0x80 | (cp & 0x3F)); n = 2; }
    else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12)); b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F)); n = 3;
    } else {
        b[0] = (char)(0xF0 | (cp >> 18)); b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (char)(0x80 | (cp & 0x3F)); n = 4;
    }
    ej_sb_putn(sb, b, n);
}

/* Parses a string at ps->p (which points at '"'). Returns 1 and the decoded bytes. */
static int parse_string(ej_parser *ps, char **out, size_t *out_len)
{
    ej_sb sb = {0};
    ps->p++;                                            /* opening quote */
    const unsigned char *run = ps->p;
    for (;;) {
        if (ps->p >= ps->end) goto fail;
        unsigned char c = *ps->p;
        if (c == '"') {
            ej_sb_putn(&sb, run, (size_t)(ps->p - run));
            ps->p++;
            break;
        }
        if (c < 0x20) goto fail;
        if (c >= 0x80) {
            size_t k = utf8_seq(ps->p, (size_t)(ps->end - ps->p));
            if (!k) goto fail;
            ps->p += k;
            continue;
        }
        if (c != '\\') { ps->p++; continue; }
        ej_sb_putn(&sb, run, (size_t)(ps->p - run));
        ps->p++;
        if (ps->p >= ps->end) goto fail;
        c = *ps->p++;
        switch (c) {
        case '"': ej_sb_putc(&sb, '"'); break;
        case '\\': ej_sb_putc(&sb, '\\'); break;
        case '/': ej_sb_putc(&sb, '/'); break;
        case 'b': ej_sb_putc(&sb, '\b'); break;
        case 'f': ej_sb_putc(&sb, '\f'); break;
        case 'n': ej_sb_putc(&sb, '\n'); break;
        case 'r': ej_sb_putc(&sb, '\r'); break;
        case 't': ej_sb_putc(&sb, '\t'); break;
        case 'u': {
            unsigned cp, lo;
            if (ps->end - ps->p < 4 || !hex4(ps->p, &cp)) goto fail;
            ps->p += 4;
            if (cp >= 0xDC00 && cp <= 0xDFFF) goto fail;            /* lone low surrogate */
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u' ||
                    !hex4(ps->p + 2, &lo) || lo < 0xDC00 || lo > 0xDFFF)
                    goto fail;                                       /* lone high surrogate */
                ps->p += 6;
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            }
            put_utf8(&sb, cp);
            break;
        }
        default: goto fail;
        }
        run = ps->p;
    }
    if (sb.err) { ps->nomem = 1; goto fail; }
    size_t len = sb.len;
    char *s = ej_sb_take(&sb);
    if (!s) { ps->nomem = 1; return 0; }
    *out = s;
    *out_len = len;
    return 1;
fail:
    if (sb.err) ps->nomem = 1;
    ej_sb_free(&sb);
    return 0;
}

static int is_digit(unsigned char c) { return c >= '0' && c <= '9'; }

static int parse_number(ej_parser *ps, ej_value *v)
{
    const unsigned char *p = ps->p, *e = ps->end;
    int neg = 0, is_int = 1, overflow = 0;
    uint64_t mag = 0;
    const uint64_t limit_pos = (uint64_t)INT64_MAX;
    if (p < e && *p == '-') { neg = 1; p++; }
    if (p >= e || !is_digit(*p)) return 0;
    if (*p == '0') {
        p++;
        if (p < e && is_digit(*p)) return 0;                 /* no leading zeros */
    } else {
        while (p < e && is_digit(*p)) {
            unsigned d = *p++ - '0';
            if (!overflow) {
                if (mag > (UINT64_MAX - d) / 10) overflow = 1;
                else mag = mag * 10 + d;
            }
        }
    }
    if (p < e && *p == '.') {
        is_int = 0; p++;
        if (p >= e || !is_digit(*p)) return 0;
        while (p < e && is_digit(*p)) p++;
    }
    if (p < e && (*p == 'e' || *p == 'E')) {
        is_int = 0; p++;
        if (p < e && (*p == '+' || *p == '-')) p++;
        if (p >= e || !is_digit(*p)) return 0;
        while (p < e && is_digit(*p)) p++;
    }
    if (is_int && !overflow && mag <= limit_pos + (uint64_t)neg) {
        v->is_int = 1;
        v->i = neg ? (mag == limit_pos + 1 ? INT64_MIN : -(int64_t)mag) : (int64_t)mag;
    }
    v->type = EJ_NUM;
    ps->p = p;
    return 1;
}

static int container_push(ej_parser *ps, ej_value *c, ej_value *item, char *key, size_t key_len)
{
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 4;
        ej_value **items = realloc(c->items, cap * sizeof *items);
        if (!items) { ps->nomem = 1; return 0; }
        c->items = items;
        if (c->type == EJ_OBJ) {
            char **keys = realloc(c->keys, cap * sizeof *keys);
            if (!keys) { ps->nomem = 1; return 0; }
            c->keys = keys;
            size_t *kl = realloc(c->key_lens, cap * sizeof *kl);
            if (!kl) { ps->nomem = 1; return 0; }
            c->key_lens = kl;
        }
        c->cap = cap;
    }
    c->items[c->n] = item;
    if (c->type == EJ_OBJ) { c->keys[c->n] = key; c->key_lens[c->n] = key_len; }
    c->n++;
    return 1;
}

static ej_value *parse_value(ej_parser *ps);

static int parse_container(ej_parser *ps, ej_value *v, int obj)
{
    unsigned char close = obj ? '}' : ']';
    if (++ps->depth > EJ_MAX_DEPTH) return 0;
    ps->p++;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == close) { ps->p++; ps->depth--; return 1; }
    for (;;) {
        char *key = NULL;
        size_t key_len = 0;
        skip_ws(ps);
        if (obj) {
            if (ps->p >= ps->end || *ps->p != '"' || !parse_string(ps, &key, &key_len)) return 0;
            skip_ws(ps);
            if (ps->p >= ps->end || *ps->p != ':') { free(key); return 0; }
            ps->p++;
        }
        ej_value *item = parse_value(ps);
        if (!item) { free(key); return 0; }
        if (!container_push(ps, v, item, key, key_len)) { free(key); ej_free(item); return 0; }
        skip_ws(ps);
        if (ps->p >= ps->end) return 0;
        if (*ps->p == ',') { ps->p++; continue; }
        if (*ps->p == close) { ps->p++; ps->depth--; return 1; }
        return 0;
    }
}

static int match_lit(ej_parser *ps, const char *lit)
{
    size_t n = strlen(lit);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, lit, n) != 0) return 0;
    ps->p += n;
    return 1;
}

static ej_value *parse_value(ej_parser *ps)
{
    skip_ws(ps);
    if (ps->p >= ps->end) return NULL;
    ej_value *v = calloc(1, sizeof *v);
    if (!v) { ps->nomem = 1; return NULL; }
    int ok;
    switch (*ps->p) {
    case '{': v->type = EJ_OBJ; ok = parse_container(ps, v, 1); break;
    case '[': v->type = EJ_ARR; ok = parse_container(ps, v, 0); break;
    case '"': v->type = EJ_STR; ok = parse_string(ps, &v->str, &v->len); break;
    case 't': v->type = EJ_TRUE; ok = match_lit(ps, "true"); break;
    case 'f': v->type = EJ_FALSE; ok = match_lit(ps, "false"); break;
    case 'n': v->type = EJ_NULL; ok = match_lit(ps, "null"); break;
    default: ok = parse_number(ps, v); break;
    }
    if (!ok) { ej_free(v); return NULL; }
    return v;
}

int ej_parse(const char *text, size_t len, ej_value **out)
{
    if (!text || !out) return E2EE_ERR_ARG;
    *out = NULL;
    ej_parser ps = { (const unsigned char *)text, (const unsigned char *)text + len, 0, 0 };
    ej_value *v = parse_value(&ps);
    if (v) {
        skip_ws(&ps);
        if (ps.p != ps.end) { ej_free(v); v = NULL; }
    }
    if (!v) return ps.nomem ? E2EE_ERR_NOMEM : E2EE_ERR_FORMAT;
    *out = v;
    return E2EE_OK;
}

const ej_value *ej_get(const ej_value *obj, const char *key, size_t *count)
{
    const ej_value *found = NULL;
    size_t c = 0, kl = strlen(key);
    if (obj && obj->type == EJ_OBJ) {
        for (size_t i = 0; i < obj->n; i++) {
            if (obj->key_lens[i] == kl && memcmp(obj->keys[i], key, kl) == 0) {
                if (!found) found = obj->items[i];
                c++;
            }
        }
    }
    if (count) *count = c;
    return found;
}
