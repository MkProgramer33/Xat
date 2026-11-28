/* DAG bulletin-board core, hash-compatible with E2EE/dag/note.py + dag.py. See e2ee_dag.h. */
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonDigest.h>
#include "e2ee.h"
#include "e2ee_dag.h"
#include "e2ee_internal.h"
#include "e2ee_json.h"

#define DAG_SER_VERSION 1

typedef struct {
    uint8_t  hash[32];
    char    *content;          /* UTF-8, NUL-terminated; may contain \0 if received escaped */
    size_t   content_len;
    uint8_t  nparents;
    uint8_t  parents[E2EE_DAG_MAX_PARENTS][32];   /* order as received (to_dict keeps it) */
    int64_t  nonce;
    int64_t  timestamp;
    int      has_pubkey;
    uint8_t  pubkey[32];
} dag_note;

/* Open-addressing table over every hash we know of: present notes AND referenced-but-absent
   parents (note == NULL). child_count mirrors NoteDAG.child_count; a tip is a present note
   with child_count == 0. Slot index = SipHash-2-4(seed, hash) so remote peers choosing parent
   hashes cannot force probe collisions. */
typedef struct {
    uint8_t   key[32];
    dag_note *note;
    uint32_t  child_count;
    uint8_t   used;
} dag_slot;

struct e2ee_dag {
    unsigned   difficulty;
    dag_note **notes;          /* insertion order */
    size_t     nnotes, cap_notes;
    dag_slot  *slots;
    size_t     nslots, nused;  /* nslots is a power of two */
    size_t     ntips, nmissing;
    uint8_t    seed[16];
};

/* ------------------------------------------------------------------ helpers */

static const char HEXD[] = "0123456789abcdef";

static void to_hex(const uint8_t b[32], char out[65])
{
    for (int i = 0; i < 32; i++) { out[2 * i] = HEXD[b[i] >> 4]; out[2 * i + 1] = HEXD[b[i] & 15]; }
    out[64] = '\0';
}

/* Exactly 64 lowercase hex chars (hashes and PBB addresses are produced by .hexdigest()/.hex()). */
static int from_hex_lower(const char *s, size_t len, uint8_t out[32])
{
    if (!s || len != 64) return 0;
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else return 0;
        if (i & 1) out[i / 2] = (uint8_t)(out[i / 2] | d);
        else out[i / 2] = (uint8_t)(d << 4);
    }
    return 1;
}

static void put_hex_str(ej_sb *sb, const uint8_t b[32])
{
    char h[65];
    to_hex(b, h);
    ej_sb_putc(sb, '"');
    ej_sb_putn(sb, h, 64);
    ej_sb_putc(sb, '"');
}

static int cmp32(const void *a, const void *b) { return memcmp(a, b, 32); }

static uint64_t rd64le(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
                      v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
                      v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
                      v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); } while (0)

/* SipHash-2-4 (Aumasson & Bernstein) of a 32-byte message. */
static uint64_t siphash32(const uint8_t key[16], const uint8_t m[32])
{
    uint64_t k0 = rd64le(key), k1 = rd64le(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0, v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0, v3 = 0x7465646279746573ULL ^ k1;
    for (int i = 0; i < 4; i++) {
        uint64_t w = rd64le(m + 8 * i);
        v3 ^= w; SIPROUND; SIPROUND; v0 ^= w;
    }
    uint64_t b = (uint64_t)32 << 56;
    v3 ^= b; SIPROUND; SIPROUND; v0 ^= b;
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

/* ------------------------------------------------------------------ hash table */

static dag_slot *slot_find(const e2ee_dag *d, const uint8_t k[32])
{
    if (!d->nslots) return NULL;
    size_t mask = d->nslots - 1, i = (size_t)siphash32(d->seed, k) & mask;
    while (d->slots[i].used) {
        if (memcmp(d->slots[i].key, k, 32) == 0) return &d->slots[i];
        i = (i + 1) & mask;
    }
    return NULL;
}

/* Ensures `extra` more keys fit at load <= 3/4, so slot pointers stay valid meanwhile. */
static int table_reserve(e2ee_dag *d, size_t extra)
{
    if ((d->nused + extra) * 4 <= d->nslots * 3) return E2EE_OK;
    size_t n = d->nslots ? d->nslots : 64;
    while ((d->nused + extra) * 4 > n * 3) {
        if (n > SIZE_MAX / (2 * sizeof(dag_slot))) return E2EE_ERR_NOMEM;
        n *= 2;
    }
    dag_slot *ns = calloc(n, sizeof *ns);
    if (!ns) return E2EE_ERR_NOMEM;
    for (size_t j = 0; j < d->nslots; j++) {
        if (!d->slots[j].used) continue;
        size_t i = (size_t)siphash32(d->seed, d->slots[j].key) & (n - 1);
        while (ns[i].used) i = (i + 1) & (n - 1);
        ns[i] = d->slots[j];
    }
    free(d->slots);
    d->slots = ns;
    d->nslots = n;
    return E2EE_OK;
}

/* Caller must have reserved room. */
static dag_slot *slot_get_or_add(e2ee_dag *d, const uint8_t k[32], int *created)
{
    size_t mask = d->nslots - 1, i = (size_t)siphash32(d->seed, k) & mask;
    while (d->slots[i].used) {
        if (memcmp(d->slots[i].key, k, 32) == 0) { *created = 0; return &d->slots[i]; }
        i = (i + 1) & mask;
    }
    memcpy(d->slots[i].key, k, 32);
    d->slots[i].used = 1;
    d->slots[i].note = NULL;
    d->slots[i].child_count = 0;
    d->nused++;
    *created = 1;
    return &d->slots[i];
}

/* ------------------------------------------------------------------ notes */

static void note_free(dag_note *n)
{
    if (!n) return;
    free(n->content);
    free(n);
}

/* Canonical bytes = prefix || decimal(nonce) || suffix where
   prefix = {"content":<pystr>,"nonce":
   suffix = ,"parents":[<sorted>],"pubkey":<null|"hex">,"timestamp":<ts>}
   (json.dumps sort_keys order: content < nonce < parents < pubkey < timestamp). */
static int canon_parts(const dag_note *n, ej_sb *pre, ej_sb *suf)
{
    uint8_t sorted[E2EE_DAG_MAX_PARENTS][32];
    memcpy(sorted, n->parents, (size_t)n->nparents * 32);
    qsort(sorted, n->nparents, 32, cmp32);      /* lowercase hex order == byte order */

    ej_sb_puts(pre, "{\"content\":");
    ej_sb_put_pystr(pre, n->content, n->content_len);
    ej_sb_puts(pre, ",\"nonce\":");

    ej_sb_puts(suf, ",\"parents\":[");
    for (size_t i = 0; i < n->nparents; i++) {
        if (i) ej_sb_putc(suf, ',');
        put_hex_str(suf, sorted[i]);
    }
    ej_sb_puts(suf, "],\"pubkey\":");
    if (n->has_pubkey) put_hex_str(suf, n->pubkey); else ej_sb_puts(suf, "null");
    ej_sb_puts(suf, ",\"timestamp\":");
    ej_sb_put_i64(suf, n->timestamp);
    ej_sb_putc(suf, '}');
    return (pre->err || suf->err) ? E2EE_ERR_NOMEM : E2EE_OK;
}

static void hash_nonce(const CC_SHA256_CTX *base, int64_t nonce, const ej_sb *suf, uint8_t out[32])
{
    CC_SHA256_CTX c = *base;
    char buf[21];
    CC_SHA256_Update(&c, buf, (CC_LONG)ej_fmt_i64(nonce, buf));
    CC_SHA256_Update(&c, suf->buf, (CC_LONG)suf->len);
    CC_SHA256_Final(out, &c);
}

static int meets_target(const uint8_t h[32], unsigned difficulty)
{
    for (unsigned i = 0; i < difficulty; i++) {
        unsigned nib = (i & 1) ? (h[i / 2] & 15u) : (unsigned)(h[i / 2] >> 4);
        if (nib) return 0;
    }
    return 1;
}

/* mine == 0: hash n as is. mine == 1: search nonce from 0 (NoteDAG.mine) and set n->nonce. */
static int note_hash(dag_note *n, unsigned difficulty, int mine, uint8_t out[32])
{
    ej_sb pre = {0}, suf = {0};
    int rc = canon_parts(n, &pre, &suf);
    if (rc == E2EE_OK) {
        CC_SHA256_CTX base;
        CC_SHA256_Init(&base);
        CC_SHA256_Update(&base, pre.buf, (CC_LONG)pre.len);
        if (!mine) {
            hash_nonce(&base, n->nonce, &suf, out);
        } else {
            rc = E2EE_ERR_STATE;
            for (int64_t nonce = 0; nonce < INT64_MAX; nonce++) {
                hash_nonce(&base, nonce, &suf, out);
                if (meets_target(out, difficulty)) { n->nonce = nonce; rc = E2EE_OK; break; }
            }
        }
    }
    ej_sb_free(&pre);
    ej_sb_free(&suf);
    return rc;
}

static int note_canonical(const dag_note *n, char **out)
{
    ej_sb pre = {0}, suf = {0};
    int rc = canon_parts(n, &pre, &suf);
    if (rc == E2EE_OK) {
        ej_sb_put_i64(&pre, n->nonce);
        ej_sb_putn(&pre, suf.buf, suf.len);
        *out = ej_sb_take(&pre);
        if (!*out) rc = E2EE_ERR_NOMEM;
    }
    ej_sb_free(&pre);
    ej_sb_free(&suf);
    return rc;
}

/* Note.to_dict shape, compact. */
static void note_to_json(ej_sb *sb, const dag_note *n)
{
    ej_sb_puts(sb, "{\"content\":");
    ej_sb_put_pystr(sb, n->content, n->content_len);
    ej_sb_puts(sb, ",\"parents\":[");
    for (size_t i = 0; i < n->nparents; i++) {
        if (i) ej_sb_putc(sb, ',');
        put_hex_str(sb, n->parents[i]);
    }
    ej_sb_puts(sb, "],\"nonce\":");
    ej_sb_put_i64(sb, n->nonce);
    ej_sb_puts(sb, ",\"timestamp\":");
    ej_sb_put_i64(sb, n->timestamp);
    ej_sb_puts(sb, ",\"pubkey\":");
    if (n->has_pubkey) put_hex_str(sb, n->pubkey); else ej_sb_puts(sb, "null");
    ej_sb_putc(sb, '}');
}

static int dup_field(const ej_value *o, const char *key)
{
    size_t c;
    ej_get(o, key, &c);
    return c > 1;
}

/* Structural validation + decode (no hash / PoW check). */
static int note_from_value(const ej_value *v, dag_note **out)
{
    static const char *const fields[] = { "content", "parents", "nonce", "timestamp", "pubkey" };
    if (!v || v->type != EJ_OBJ) return E2EE_ERR_FORMAT;
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++)
        if (dup_field(v, fields[i])) return E2EE_ERR_FORMAT;

    const ej_value *content = ej_get(v, "content", NULL);
    const ej_value *parents = ej_get(v, "parents", NULL);
    const ej_value *nonce   = ej_get(v, "nonce", NULL);
    const ej_value *ts      = ej_get(v, "timestamp", NULL);
    const ej_value *pubkey  = ej_get(v, "pubkey", NULL);

    if (!content || content->type != EJ_STR || content->len > E2EE_DAG_MAX_CONTENT) return E2EE_ERR_FORMAT;
    if (!ts || ts->type != EJ_NUM || !ts->is_int) return E2EE_ERR_FORMAT;
    if (nonce && (nonce->type != EJ_NUM || !nonce->is_int)) return E2EE_ERR_FORMAT;
    if (parents && (parents->type != EJ_ARR || parents->n > E2EE_DAG_MAX_PARENTS)) return E2EE_ERR_FORMAT;
    if (pubkey && pubkey->type != EJ_NULL && pubkey->type != EJ_STR) return E2EE_ERR_FORMAT;

    dag_note *n = calloc(1, sizeof *n);
    if (!n) return E2EE_ERR_NOMEM;
    if (parents) {
        for (size_t i = 0; i < parents->n; i++) {
            const ej_value *p = parents->items[i];
            if (p->type != EJ_STR || !from_hex_lower(p->str, p->len, n->parents[i])) goto bad;
            for (size_t j = 0; j < i; j++)
                if (memcmp(n->parents[i], n->parents[j], 32) == 0) goto bad;   /* duplicate */
        }
        n->nparents = (uint8_t)parents->n;
    }
    if (pubkey && pubkey->type == EJ_STR) {
        if (!from_hex_lower(pubkey->str, pubkey->len, n->pubkey)) goto bad;
        n->has_pubkey = 1;
    }
    n->nonce = nonce ? nonce->i : 0;
    n->timestamp = ts->i;
    n->content = malloc(content->len + 1);
    if (!n->content) { note_free(n); return E2EE_ERR_NOMEM; }
    memcpy(n->content, content->str, content->len + 1);
    n->content_len = content->len;
    *out = n;
    return E2EE_OK;
bad:
    note_free(n);
    return E2EE_ERR_FORMAT;
}

/* Decode + recompute hash + PoW (+ optional announced hash). */
static int note_validate(const ej_value *v, unsigned difficulty, const char *announced,
                         size_t announced_len, dag_note **out)
{
    dag_note *n = NULL;
    int rc = note_from_value(v, &n);
    if (rc != E2EE_OK) return rc;
    rc = note_hash(n, difficulty, 0, n->hash);
    if (rc == E2EE_OK && !meets_target(n->hash, difficulty)) rc = E2EE_ERR_AUTH;
    if (rc == E2EE_OK && announced) {
        uint8_t a[32];
        if (!from_hex_lower(announced, announced_len, a) || memcmp(a, n->hash, 32) != 0)
            rc = E2EE_ERR_AUTH;
    }
    if (rc != E2EE_OK) { note_free(n); return rc; }
    *out = n;
    return E2EE_OK;
}

/* Takes ownership of n (freed on duplicate or error). Atomic: on NOMEM nothing changes. */
static int dag_insert(e2ee_dag *d, dag_note *n, int *inserted)
{
    *inserted = 0;
    dag_slot *s = slot_find(d, n->hash);
    if (s && s->note) { note_free(n); return E2EE_OK; }
    if (table_reserve(d, 1u + n->nparents) != E2EE_OK) { note_free(n); return E2EE_ERR_NOMEM; }
    if (d->nnotes == d->cap_notes) {
        size_t cap = d->cap_notes ? d->cap_notes * 2 : 64;
        dag_note **nn = realloc(d->notes, cap * sizeof *nn);
        if (!nn) { note_free(n); return E2EE_ERR_NOMEM; }
        d->notes = nn;
        d->cap_notes = cap;
    }
    int created;
    s = slot_get_or_add(d, n->hash, &created);
    if (created) d->ntips++;          /* nobody references it yet */
    else d->nmissing--;               /* was a placeholder: already has children, not a tip */
    s->note = n;
    d->notes[d->nnotes++] = n;
    for (size_t i = 0; i < n->nparents; i++) {
        dag_slot *ps = slot_get_or_add(d, n->parents[i], &created);
        if (created) d->nmissing++;
        else if (ps->note && ps->child_count == 0) d->ntips--;
        if (ps->child_count < UINT32_MAX) ps->child_count++;
    }
    *inserted = 1;
    return E2EE_OK;
}

/* Uniform in [0, n) via rejection sampling on SecRandomCopyBytes output. */
static int rand_below(uint32_t n, uint32_t *out)
{
    uint32_t threshold = (uint32_t)(0u - n) % n, r;
    do {
        if (e2ee_random((uint8_t *)&r, sizeof r) != E2EE_OK) return E2EE_ERR_RNG;
    } while (r < threshold);
    *out = r % n;
    return E2EE_OK;
}

/* ------------------------------------------------------------------ public API */

int e2ee_dag_create(unsigned difficulty, e2ee_dag **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (difficulty > E2EE_DAG_MAX_DIFFICULTY) return E2EE_ERR_ARG;
    e2ee_dag *d = calloc(1, sizeof *d);
    if (!d) return E2EE_ERR_NOMEM;
    d->difficulty = difficulty;
    if (e2ee_random(d->seed, sizeof d->seed) != E2EE_OK) { free(d); return E2EE_ERR_RNG; }
    *out = d;
    return E2EE_OK;
}

void e2ee_dag_free(e2ee_dag *d)
{
    if (!d) return;
    for (size_t i = 0; i < d->nnotes; i++) note_free(d->notes[i]);
    free(d->notes);
    free(d->slots);
    free(d);
}

void e2ee_string_free(char *s) { free(s); }

static int finish_note_out(const dag_note *n, char **note_json_out, char hash_out[65])
{
    if (hash_out) to_hex(n->hash, hash_out);
    if (note_json_out) {
        ej_sb sb = {0};
        note_to_json(&sb, n);
        *note_json_out = ej_sb_take(&sb);
        if (!*note_json_out) return E2EE_ERR_NOMEM;
    }
    return E2EE_OK;
}

int e2ee_dag_add_local(e2ee_dag *d, const char *content, const char *pubkey, int64_t timestamp,
                       char **note_json_out, char hash_out[65])
{
    if (note_json_out) *note_json_out = NULL;
    if (!d || !content) return E2EE_ERR_ARG;
    size_t clen = strlen(content);
    if (clen > E2EE_DAG_MAX_CONTENT || !ej_utf8_valid((const unsigned char *)content, clen))
        return E2EE_ERR_ARG;

    dag_note *n = calloc(1, sizeof *n);
    if (!n) return E2EE_ERR_NOMEM;
    if (pubkey) {
        if (!from_hex_lower(pubkey, strlen(pubkey), n->pubkey)) { note_free(n); return E2EE_ERR_ARG; }
        n->has_pubkey = 1;
    }
    n->timestamp = timestamp;
    n->content = malloc(clen + 1);
    if (!n->content) { note_free(n); return E2EE_ERR_NOMEM; }
    memcpy(n->content, content, clen + 1);
    n->content_len = clen;

    /* select_parents (uniform): tips in insertion order, partial Fisher-Yates for k picks. */
    if (d->ntips) {
        dag_note **tips = malloc(d->ntips * sizeof *tips);
        if (!tips) { note_free(n); return E2EE_ERR_NOMEM; }
        size_t nt = 0;
        for (size_t i = 0; i < d->nnotes && nt < d->ntips; i++) {
            const dag_slot *s = slot_find(d, d->notes[i]->hash);
            if (s && s->child_count == 0) tips[nt++] = d->notes[i];
        }
        size_t k = nt < E2EE_DAG_K ? nt : E2EE_DAG_K;
        for (size_t i = 0; i < k; i++) {
            uint32_t r;
            if (rand_below((uint32_t)(nt - i), &r) != E2EE_OK) { free(tips); note_free(n); return E2EE_ERR_RNG; }
            dag_note *t = tips[i + r];
            tips[i + r] = tips[i];
            tips[i] = t;
            memcpy(n->parents[i], t->hash, 32);
        }
        n->nparents = (uint8_t)k;
        free(tips);
    }

    int rc = note_hash(n, d->difficulty, 1, n->hash);
    if (rc != E2EE_OK) { note_free(n); return rc; }
    uint8_t h[32];
    memcpy(h, n->hash, 32);
    int inserted;
    rc = dag_insert(d, n, &inserted);            /* n may be freed (duplicate) */
    if (rc != E2EE_OK) return rc;
    return finish_note_out(slot_find(d, h)->note, note_json_out, hash_out);
}

static int parse_input(const char *json, ej_value **out)
{
    if (!json) return E2EE_ERR_ARG;
    return ej_parse(json, strlen(json), out);
}

int e2ee_dag_insert_json(e2ee_dag *d, const char *note_json, char hash_out[65])
{
    if (!d || !note_json) return E2EE_ERR_ARG;
    ej_value *v;
    int rc = parse_input(note_json, &v);
    if (rc != E2EE_OK) return rc;
    dag_note *n = NULL;
    rc = note_validate(v, d->difficulty, NULL, 0, &n);
    ej_free(v);
    if (rc != E2EE_OK) return rc;
    uint8_t h[32];
    memcpy(h, n->hash, 32);
    int inserted;
    rc = dag_insert(d, n, &inserted);
    if (rc == E2EE_OK && hash_out) to_hex(h, hash_out);
    return rc;
}

/* Loads {"notes":{hash:note}} or {"notes":[note]}. strict: the first invalid note fails the
   call (deserialize); otherwise invalid notes are skipped and counted (insert_many). */
static int load_notes(e2ee_dag *d, const ej_value *root, int strict, int *inserted_out, int *rejected_out)
{
    size_t cnt;
    const ej_value *notes = ej_get(root, "notes", &cnt);
    if (!notes || cnt != 1 || (notes->type != EJ_OBJ && notes->type != EJ_ARR)) return E2EE_ERR_FORMAT;
    int inserted = 0, rejected = 0;
    for (size_t i = 0; i < notes->n; i++) {
        const char *key = notes->type == EJ_OBJ ? notes->keys[i] : NULL;
        size_t key_len = notes->type == EJ_OBJ ? notes->key_lens[i] : 0;
        dag_note *n = NULL;
        int rc = note_validate(notes->items[i], d->difficulty, key, key_len, &n);
        if (rc == E2EE_ERR_NOMEM) return rc;
        if (rc != E2EE_OK) {
            if (strict) return rc;
            rejected++;
            continue;
        }
        int ins;
        rc = dag_insert(d, n, &ins);
        if (rc != E2EE_OK) return rc;
        if (ins && inserted < INT32_MAX) inserted++;
    }
    if (inserted_out) *inserted_out = inserted;
    if (rejected_out) *rejected_out = rejected;
    return E2EE_OK;
}

int e2ee_dag_insert_many_json(e2ee_dag *d, const char *json, int *rejected)
{
    if (rejected) *rejected = 0;
    if (!d || !json) return E2EE_ERR_ARG;
    ej_value *v;
    int rc = parse_input(json, &v);
    if (rc != E2EE_OK) return rc;
    int inserted = 0;
    rc = v->type == EJ_OBJ ? load_notes(d, v, 0, &inserted, rejected) : E2EE_ERR_FORMAT;
    ej_free(v);
    return rc == E2EE_OK ? inserted : rc;
}

int e2ee_dag_has(const e2ee_dag *d, const char *hash_hex)
{
    uint8_t h[32];
    if (!d || !hash_hex || !from_hex_lower(hash_hex, strnlen(hash_hex, 65), h)) return 0;
    const dag_slot *s = slot_find(d, h);
    return s && s->note ? 1 : 0;
}

size_t e2ee_dag_count(const e2ee_dag *d) { return d ? d->nnotes : 0; }
size_t e2ee_dag_tip_count(const e2ee_dag *d) { return d ? d->ntips : 0; }

static int take_out(ej_sb *sb, char **out)
{
    *out = ej_sb_take(sb);
    return *out ? E2EE_OK : E2EE_ERR_NOMEM;
}

static void put_hash_list(ej_sb *sb, const uint8_t (*hashes)[32], size_t n)
{
    ej_sb_puts(sb, "{\"hashes\":[");
    for (size_t i = 0; i < n; i++) {
        if (i) ej_sb_putc(sb, ',');
        put_hex_str(sb, hashes[i]);
    }
    ej_sb_puts(sb, "]}");
}

int e2ee_dag_inventory_json(const e2ee_dag *d, char **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!d) return E2EE_ERR_ARG;
    ej_sb sb = {0};
    ej_sb_puts(&sb, "{\"hashes\":[");
    for (size_t i = 0; i < d->nnotes; i++) {
        if (i) ej_sb_putc(&sb, ',');
        put_hex_str(&sb, d->notes[i]->hash);
    }
    ej_sb_puts(&sb, "]}");
    return take_out(&sb, out);
}

static void put_note_entry(ej_sb *sb, const dag_note *n, int first)
{
    if (!first) ej_sb_putc(sb, ',');
    put_hex_str(sb, n->hash);
    ej_sb_putc(sb, ':');
    note_to_json(sb, n);
}

int e2ee_dag_notes_json(const e2ee_dag *d, const char *pubkey_filter, char **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!d) return E2EE_ERR_ARG;
    uint8_t f[32];
    /* A filter that is not a valid address can never equal a stored pubkey. */
    int filter_ok = pubkey_filter && from_hex_lower(pubkey_filter, strnlen(pubkey_filter, 65), f);
    ej_sb sb = {0};
    ej_sb_puts(&sb, "{\"notes\":{");
    int first = 1;
    for (size_t i = 0; i < d->nnotes; i++) {
        const dag_note *n = d->notes[i];
        if (pubkey_filter && !(filter_ok && n->has_pubkey && memcmp(n->pubkey, f, 32) == 0)) continue;
        put_note_entry(&sb, n, first);
        first = 0;
    }
    ej_sb_puts(&sb, "}}");
    return take_out(&sb, out);
}

int e2ee_dag_get_notes_json(const e2ee_dag *d, const char *hashes_json, char **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!d || !hashes_json) return E2EE_ERR_ARG;
    ej_value *v;
    int rc = parse_input(hashes_json, &v);
    if (rc != E2EE_OK) return rc;
    size_t cnt;
    const ej_value *hs = ej_get(v, "hashes", &cnt);
    if (!hs || cnt != 1 || hs->type != EJ_ARR) { ej_free(v); return E2EE_ERR_FORMAT; }
    uint8_t (*want)[32] = malloc((hs->n ? hs->n : 1) * 32);
    if (!want) { ej_free(v); return E2EE_ERR_NOMEM; }
    size_t nw = 0;
    for (size_t i = 0; i < hs->n; i++) {
        const ej_value *h = hs->items[i];
        if (h->type != EJ_STR) { free(want); ej_free(v); return E2EE_ERR_FORMAT; }
        if (from_hex_lower(h->str, h->len, want[nw])) nw++;
    }
    ej_free(v);
    qsort(want, nw, 32, cmp32);
    ej_sb sb = {0};
    ej_sb_puts(&sb, "{\"notes\":{");
    int first = 1;
    for (size_t i = 0; i < nw; i++) {
        if (i && memcmp(want[i], want[i - 1], 32) == 0) continue;
        const dag_slot *s = slot_find(d, want[i]);
        if (!s || !s->note) continue;
        put_note_entry(&sb, s->note, first);
        first = 0;
    }
    ej_sb_puts(&sb, "}}");
    free(want);
    return take_out(&sb, out);
}

int e2ee_dag_missing_parents_json(const e2ee_dag *d, char **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!d) return E2EE_ERR_ARG;
    uint8_t (*miss)[32] = malloc((d->nmissing ? d->nmissing : 1) * 32);
    if (!miss) return E2EE_ERR_NOMEM;
    size_t nm = 0;
    for (size_t i = 0; i < d->nslots && nm < d->nmissing; i++)
        if (d->slots[i].used && !d->slots[i].note) memcpy(miss[nm++], d->slots[i].key, 32);
    qsort(miss, nm, 32, cmp32);       /* table order depends on the random seed */
    ej_sb sb = {0};
    put_hash_list(&sb, (const uint8_t (*)[32])miss, nm);
    free(miss);
    return take_out(&sb, out);
}

int e2ee_dag_serialize(const e2ee_dag *d, char **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!d) return E2EE_ERR_ARG;
    ej_sb sb = {0};
    ej_sb_puts(&sb, "{\"version\":");
    ej_sb_put_i64(&sb, DAG_SER_VERSION);
    ej_sb_puts(&sb, ",\"difficulty\":");
    ej_sb_put_i64(&sb, d->difficulty);
    ej_sb_puts(&sb, ",\"notes\":[");
    for (size_t i = 0; i < d->nnotes; i++) {
        if (i) ej_sb_putc(&sb, ',');
        note_to_json(&sb, d->notes[i]);
    }
    ej_sb_puts(&sb, "]}");
    return take_out(&sb, out);
}

int e2ee_dag_deserialize(const char *json, unsigned difficulty, e2ee_dag **out)
{
    if (!out) return E2EE_ERR_ARG;
    *out = NULL;
    if (!json) return E2EE_ERR_ARG;
    e2ee_dag *d;
    int rc = e2ee_dag_create(difficulty, &d);
    if (rc != E2EE_OK) return rc;
    ej_value *v;
    rc = parse_input(json, &v);
    if (rc != E2EE_OK) { e2ee_dag_free(d); return rc; }
    size_t cnt;
    const ej_value *ver = ej_get(v, "version", &cnt);
    if (v->type != EJ_OBJ || cnt > 1 ||
        (ver && (ver->type != EJ_NUM || !ver->is_int || ver->i != DAG_SER_VERSION)))
        rc = E2EE_ERR_FORMAT;
    else
        rc = load_notes(d, v, 1, NULL, NULL);
    ej_free(v);
    if (rc != E2EE_OK) { e2ee_dag_free(d); return rc; }
    *out = d;
    return E2EE_OK;
}

/* ------------------------------------------------------------------ test hook */

int e2ee_dag_canonical(const char *note_json, char **canon_out, char hash_hex[65])
{
    if (!note_json || !canon_out) return E2EE_ERR_ARG;
    *canon_out = NULL;
    ej_value *v;
    int rc = parse_input(note_json, &v);
    if (rc != E2EE_OK) return rc;
    dag_note *n = NULL;
    rc = note_from_value(v, &n);
    ej_free(v);
    if (rc != E2EE_OK) return rc;
    rc = note_hash(n, 0, 0, n->hash);
    if (rc == E2EE_OK) rc = note_canonical(n, canon_out);
    if (rc == E2EE_OK && hash_hex) to_hex(n->hash, hash_hex);
    note_free(n);
    return rc;
}
