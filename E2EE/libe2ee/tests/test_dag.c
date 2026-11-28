/* libe2ee DAG unit tests: Python-compatible escaping/canonical bytes, known hashes,
   proof of work, tamper rejection, idempotency, tips/parent selection, missing parents,
   persistence round-trip, bulk insert. Reference vectors generated with E2EE/dag/note.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "e2ee.h"
#include "e2ee_dag.h"
#include "e2ee_internal.h"
#include "e2ee_json.h"

static int g_checks, g_fail;

#define CHECK(cond) do { g_checks++; if (!(cond)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_RC(expr, want) do { int rc_ = (expr); g_checks++; if (rc_ != (want)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s = %d (%s), want %d\n", __FILE__, __LINE__, #expr, rc_, \
            e2ee_strerror(rc_), (want)); } } while (0)

#define H64(c) c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c \
               c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c
#define H32(c) c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c
#define PK_AB  H32("ab")
#define PK_CD  H32("cd")

static int starts_with_zeros(const char *h, unsigned n)
{
    for (unsigned i = 0; i < n; i++) if (h[i] != '0') return 0;
    return 1;
}

/* Parses `json` and returns the string array under key (or NULL); caller ej_free(*root). */
static const ej_value *json_get(const char *json, const char *key, ej_value **root)
{
    *root = NULL;
    if (ej_parse(json, strlen(json), root) != E2EE_OK) return NULL;
    return ej_get(*root, key, NULL);
}

/* ------------------------------------------------------------ canonical bytes */

static const struct { const char *in, *canon, *hash; } k_vectors[] = {
    { "{\"content\": \"hola\", \"parents\": [], \"nonce\": 0, \"timestamp\": 1700000000, \"pubkey\": null}",
      "{\"content\":\"hola\",\"nonce\":0,\"parents\":[],\"pubkey\":null,\"timestamp\":1700000000}",
      "af7c75111902c3776b69172ba43900b1e1f7a26fc8919e66a65c058a5e45e1a6" },
    /* every escape class + 0x7f, '/', 2/3/4-byte UTF-8 (surrogate pair in input), U+2028,
       unsorted parents, negative timestamp, pubkey */
    { "{\"content\": \"q\\\"b\\\\s\\nr\\rt\\tb\\bf\\f\\u0000\\u0001\\u001f\\u007f/\\u00e9\\u20ac\\ud83d\\ude00\\u2028\", "
      "\"parents\": [\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\", "
      "\"000000000000000000000000000000000000000000000000000000000000000a\"], \"nonce\": 12345, "
      "\"timestamp\": -5, \"pubkey\": \"abababababababababababababababababababababababababababababababab\"}",
      "{\"content\":\"q\\\"b\\\\s\\nr\\rt\\tb\\bf\\f\\u0000\\u0001\\u001f\x7f""/\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80"
      "\xe2\x80\xa8\",\"nonce\":12345,\"parents\":[\"000000000000000000000000000000000000000000000000000000000000000a\","
      "\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"],\"pubkey\":"
      "\"abababababababababababababababababababababababababababababababab\",\"timestamp\":-5}",
      "b85779be9990c96e40c996ab5fea090354658bd44cccf916c8ed07d07d15a112" },
    /* JSON-in-JSON content (like the real `c` payload), int64 max nonce */
    { "{\"content\": \"{\\\"h\\\": \\\"AAA=\\\", \\\"c\\\": \\\"x\\\\\\\"y\\\\\\\\z\\\"}\", \"parents\": "
      "[\"000000000000000000000000000000000000000000000000000000000000000a\"], \"nonce\": 9223372036854775807, "
      "\"timestamp\": 0, \"pubkey\": \"abababababababababababababababababababababababababababababababab\"}",
      "{\"content\":\"{\\\"h\\\": \\\"AAA=\\\", \\\"c\\\": \\\"x\\\\\\\"y\\\\\\\\z\\\"}\",\"nonce\":9223372036854775807,"
      "\"parents\":[\"000000000000000000000000000000000000000000000000000000000000000a\"],\"pubkey\":"
      "\"abababababababababababababababababababababababababababababababab\",\"timestamp\":0}",
      "9f1ba454d2804106d9e07445cf5a12d9126d1c561645ae21e162e2270c4e351f" },
};

static void test_canonical_vectors(void)
{
    for (size_t i = 0; i < sizeof k_vectors / sizeof *k_vectors; i++) {
        char *canon = NULL, hash[65];
        CHECK_RC(e2ee_dag_canonical(k_vectors[i].in, &canon, hash), E2EE_OK);
        CHECK(canon && strcmp(canon, k_vectors[i].canon) == 0);
        CHECK(strcmp(hash, k_vectors[i].hash) == 0);
        if (canon && strcmp(canon, k_vectors[i].canon) != 0)
            fprintf(stderr, "  got  %s\n  want %s\n", canon, k_vectors[i].canon);
        e2ee_string_free(canon);
    }
}

static void test_escaping(void)
{
    static const struct { const char *in, *out; } cases[] = {
        { "\"\"", "\"\"" },
        { "\"a\\\"b\"", "\"a\\\"b\"" },
        { "\"back\\\\slash\"", "\"back\\\\slash\"" },
        { "\"\\n\\r\\t\\b\\f\"", "\"\\n\\r\\t\\b\\f\"" },
        { "\"\\u0000\\u0007\\u000b\\u001F\"", "\"\\u0000\\u0007\\u000b\\u001f\"" },   /* lowercase hex out */
        { "\"\\/ \\u007f \\u00e9\"", "\"/ \x7f \xc3\xa9\"" },                          /* '/' and DEL raw */
        { "\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"", "\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"" },
        { "\"\\uD83D\\uDE00 \\u2028\\u2029\"", "\"\xf0\x9f\x98\x80 \xe2\x80\xa8\xe2\x80\xa9\"" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        ej_value *v = NULL;
        CHECK_RC(ej_parse(cases[i].in, strlen(cases[i].in), &v), E2EE_OK);
        if (!v) continue;
        CHECK(v->type == EJ_STR);
        ej_sb sb = {0};
        ej_sb_put_pystr(&sb, v->str, v->len);
        char *s = ej_sb_take(&sb);
        CHECK(s && strcmp(s, cases[i].out) == 0);
        if (s && strcmp(s, cases[i].out) != 0) fprintf(stderr, "  case %zu got %s\n", i, s);
        free(s);
        ej_free(v);
    }

    static const char *const bad[] = {
        "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\xff\"", "\"\xc0\xaf\"",   /* lone surrogates, bad/overlong UTF-8 */
        "\"\xed\xa0\x80\"", "\"\xf4\x90\x80\x80\"", "\"a\nb\"", "\"\\x\"", "\"abc",        /* CESU, >U+10FFFF, raw LF, bad escape */
        "NaN", "Infinity", "01", "1.", "-", "{\"a\":1,}", "[1,]", "{\"a\" 1}", "[1] x", "",
        "\"\\u12\"", "tru", "{1:2}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        ej_value *v = NULL;
        int rc = ej_parse(bad[i], strlen(bad[i]), &v);
        CHECK(rc == E2EE_ERR_FORMAT);
        if (rc != E2EE_ERR_FORMAT) fprintf(stderr, "  accepted bad[%zu]\n", i);
        ej_free(v);
    }
    /* depth limit */
    char deep[2 * EJ_MAX_DEPTH + 8];
    size_t n = EJ_MAX_DEPTH + 1;
    memset(deep, '[', n);
    memset(deep + n, ']', n);
    deep[2 * n] = '\0';
    ej_value *v = NULL;
    CHECK_RC(ej_parse(deep, strlen(deep), &v), E2EE_ERR_FORMAT);
    memset(deep, '[', EJ_MAX_DEPTH);
    memset(deep + EJ_MAX_DEPTH, ']', EJ_MAX_DEPTH);
    deep[2 * EJ_MAX_DEPTH] = '\0';
    CHECK_RC(ej_parse(deep, strlen(deep), &v), E2EE_OK);
    ej_free(v);

    /* integers */
    static const struct { const char *in; int is_int; long long i; } nums[] = {
        { "0", 1, 0 }, { "-0", 1, 0 }, { "-9223372036854775808", 1, INT64_MIN },
        { "9223372036854775807", 1, INT64_MAX }, { "9223372036854775808", 0, 0 },
        { "1.0", 0, 0 }, { "1e3", 0, 0 }, { "-12", 1, -12 },
    };
    for (size_t i = 0; i < sizeof nums / sizeof *nums; i++) {
        v = NULL;
        CHECK_RC(ej_parse(nums[i].in, strlen(nums[i].in), &v), E2EE_OK);
        CHECK(v && v->type == EJ_NUM && v->is_int == nums[i].is_int && (!v->is_int || v->i == nums[i].i));
        ej_free(v);
    }
}

static void test_field_validation(void)
{
    char *c = NULL, h[65];
    /* defaults like Note.from_dict: parents [] / nonce 0 / pubkey None; unknown fields ignored */
    CHECK_RC(e2ee_dag_canonical("{\"timestamp\":1700000000,\"content\":\"hola\",\"extra\":[1,{\"x\":null}]}", &c, h), E2EE_OK);
    CHECK(c && strcmp(h, k_vectors[0].hash) == 0);
    e2ee_string_free(c);

    static const char *const bad[] = {
        "[]", "\"x\"",
        "{\"content\":\"a\"}",                                        /* no timestamp */
        "{\"timestamp\":1}",                                          /* no content */
        "{\"content\":1,\"timestamp\":1}",
        "{\"content\":null,\"timestamp\":1}",
        "{\"content\":\"a\",\"timestamp\":1.5}",
        "{\"content\":\"a\",\"timestamp\":\"1\"}",
        "{\"content\":\"a\",\"timestamp\":1,\"nonce\":1e2}",
        "{\"content\":\"a\",\"timestamp\":1,\"nonce\":true}",
        "{\"content\":\"a\",\"timestamp\":1,\"nonce\":99999999999999999999}",
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":null}",
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":\"" H64("a") "\"}",
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":[\"" H64("A") "\"]}",       /* uppercase */
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":[\"abc\"]}",
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":[1]}",
        "{\"content\":\"a\",\"timestamp\":1,\"parents\":[\"" H64("a") "\",\"" H64("a") "\"]}",  /* duplicate */
        "{\"content\":\"a\",\"timestamp\":1,\"pubkey\":\"" H64("A") "\"}",
        "{\"content\":\"a\",\"timestamp\":1,\"pubkey\":\"ab\"}",
        "{\"content\":\"a\",\"timestamp\":1,\"pubkey\":5}",
        "{\"content\":\"a\",\"content\":\"b\",\"timestamp\":1}",       /* duplicate field */
        "{\"content\":\"a\",\"timestamp\":1,\"timestamp\":1}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        c = NULL;
        int rc = e2ee_dag_canonical(bad[i], &c, h);
        CHECK(rc == E2EE_ERR_FORMAT);
        if (rc != E2EE_ERR_FORMAT) fprintf(stderr, "  accepted bad note[%zu]: %s\n", i, bad[i]);
        e2ee_string_free(c);
    }

    /* 8 parents ok, 9 rejected; content 64 KiB ok, 64 KiB + 1 rejected */
    char buf[2048];
    strcpy(buf, "{\"content\":\"a\",\"timestamp\":1,\"parents\":[");
    for (int i = 0; i < 9; i++) {
        char p[70];
        snprintf(p, sizeof p, "%s\"%063d%d\"", i ? "," : "", 0, i);
        strcat(buf, p);
        if (i == 7) {
            char ok[2048];
            snprintf(ok, sizeof ok, "%s]}", buf);
            c = NULL;
            CHECK_RC(e2ee_dag_canonical(ok, &c, h), E2EE_OK);
            e2ee_string_free(c);
        }
    }
    strcat(buf, "]}");
    c = NULL;
    CHECK_RC(e2ee_dag_canonical(buf, &c, h), E2EE_ERR_FORMAT);

    size_t big = E2EE_DAG_MAX_CONTENT + 1;
    char *note = malloc(big + 64);
    for (int extra = 0; extra < 2; extra++) {
        size_t len = E2EE_DAG_MAX_CONTENT + (size_t)extra;
        strcpy(note, "{\"timestamp\":1,\"content\":\"");
        size_t o = strlen(note);
        memset(note + o, 'x', len);
        strcpy(note + o + len, "\"}");
        c = NULL;
        CHECK_RC(e2ee_dag_canonical(note, &c, h), extra ? E2EE_ERR_FORMAT : E2EE_OK);
        e2ee_string_free(c);
    }
    free(note);
}

/* ------------------------------------------------------------ PoW / insert */

#define GENESIS_PY "{\"content\":\"genesis\",\"parents\":[],\"nonce\":1221,\"timestamp\":1700000000,\"pubkey\":\"" PK_CD "\"}"
#define GENESIS_PY_HASH "000cbe1fe22b2aefc7aaff67a21b10601d1bee048b6f5f136b188e7cf08f05ff"

static void test_insert_python_note(void)
{
    e2ee_dag *d = NULL;
    char h[65];
    CHECK_RC(e2ee_dag_create(3, &d), E2EE_OK);
    CHECK_RC(e2ee_dag_insert_json(d, GENESIS_PY, h), E2EE_OK);
    CHECK(strcmp(h, GENESIS_PY_HASH) == 0);
    CHECK(e2ee_dag_has(d, GENESIS_PY_HASH) == 1);
    CHECK(e2ee_dag_count(d) == 1 && e2ee_dag_tip_count(d) == 1);

    /* idempotent: same note again, also with whitespace / different key order / unknown field */
    CHECK_RC(e2ee_dag_insert_json(d, GENESIS_PY, h), E2EE_OK);
    CHECK_RC(e2ee_dag_insert_json(d, " { \"pubkey\" : \"" PK_CD "\" , \"timestamp\":1700000000, \"nonce\":1221,"
                                     "\"content\":\"genesis\", \"hash\":\"ignored\"} ", h), E2EE_OK);
    CHECK(strcmp(h, GENESIS_PY_HASH) == 0);
    CHECK(e2ee_dag_count(d) == 1);

    /* tampered: content / nonce changed (Python hashes 9355…, 33a6… — no PoW) */
    CHECK_RC(e2ee_dag_insert_json(d, "{\"content\":\"genesiS\",\"parents\":[],\"nonce\":1221,\"timestamp\":1700000000,"
                                     "\"pubkey\":\"" PK_CD "\"}", h), E2EE_ERR_AUTH);
    CHECK_RC(e2ee_dag_insert_json(d, "{\"content\":\"genesis\",\"parents\":[],\"nonce\":1222,\"timestamp\":1700000000,"
                                     "\"pubkey\":\"" PK_CD "\"}", h), E2EE_ERR_AUTH);
    CHECK_RC(e2ee_dag_insert_json(d, "{\"content\":\"genesis\",\"parents\":[],\"nonce\":1221,\"timestamp\":1700000001,"
                                     "\"pubkey\":\"" PK_CD "\"}", h), E2EE_ERR_AUTH);
    CHECK_RC(e2ee_dag_insert_json(d, "{\"content\":\"genesis\",\"parents\":[],\"nonce\":1221,\"timestamp\":1700000000,"
                                     "\"pubkey\":null}", h), E2EE_ERR_AUTH);
    CHECK_RC(e2ee_dag_insert_json(d, "not json", h), E2EE_ERR_FORMAT);
    CHECK(e2ee_dag_count(d) == 1);
    e2ee_dag_free(d);

    /* the same note fails a higher difficulty (hash has exactly 3 leading zeros) */
    CHECK_RC(e2ee_dag_create(4, &d), E2EE_OK);
    CHECK_RC(e2ee_dag_insert_json(d, GENESIS_PY, h), E2EE_ERR_AUTH);
    e2ee_dag_free(d);
}

static void test_mining(void)
{
    e2ee_dag *d = NULL;
    CHECK_RC(e2ee_dag_create(3, &d), E2EE_OK);
    for (int i = 0; i < 12; i++) {
        char *js = NULL, h[65], content[64];
        snprintf(content, sizeof content, "msg %d \"q\" \\ \n é😀", i);
        CHECK_RC(e2ee_dag_add_local(d, content, i % 2 ? PK_AB : NULL, 1700000000 + i, &js, h), E2EE_OK);
        CHECK(starts_with_zeros(h, 3));
        CHECK(strlen(h) == 64 && e2ee_dag_has(d, h));
        /* re-inserting our own output is a no-op; its recomputed hash matches */
        char h2[65];
        CHECK_RC(e2ee_dag_insert_json(d, js, h2), E2EE_OK);
        CHECK(strcmp(h, h2) == 0);
        char *canon = NULL, h3[65];
        CHECK_RC(e2ee_dag_canonical(js, &canon, h3), E2EE_OK);
        CHECK(strcmp(h, h3) == 0);
        e2ee_string_free(canon);
        e2ee_string_free(js);
    }
    CHECK(e2ee_dag_count(d) == 12);
    CHECK(e2ee_dag_tip_count(d) == 1);        /* sequential local adds: a chain */

    /* difficulty 64 is accepted by create, but 65 is not */
    e2ee_dag *x = NULL;
    CHECK_RC(e2ee_dag_create(65, &x), E2EE_ERR_ARG);
    CHECK(x == NULL);
    /* local argument validation */
    char h[65];
    CHECK_RC(e2ee_dag_add_local(d, NULL, NULL, 0, NULL, h), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_add_local(d, "x", "ab", 0, NULL, h), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_add_local(d, "x", H32("AB"), 0, NULL, h), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_add_local(d, "bad \xff utf8", NULL, 0, NULL, h), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_add_local(NULL, "x", NULL, 0, NULL, h), E2EE_ERR_ARG);
    CHECK(e2ee_dag_count(d) == 12);
    e2ee_dag_free(d);
}

/* Builds a difficulty-0 note JSON (any hash meets the target). */
static void mk_note(char *out, size_t cap, const char *content, const char *p1, const char *p2)
{
    char ps[160] = "";
    if (p1) snprintf(ps, sizeof ps, "\"%s\"", p1);
    if (p2) {
        size_t l = strlen(ps);
        snprintf(ps + l, sizeof ps - l, "%s\"%s\"", p1 ? "," : "", p2);
    }
    snprintf(out, cap, "{\"content\":\"%s\",\"parents\":[%s],\"nonce\":0,\"timestamp\":1,\"pubkey\":null}",
             content, ps);
}

static void test_tips_and_parents(void)
{
    e2ee_dag *d = NULL;
    char g[65], a[65], b[65], c[65], js[512];
    CHECK_RC(e2ee_dag_create(0, &d), E2EE_OK);

    /* empty DAG: local note is genesis-like with [] parents */
    char *out = NULL;
    CHECK_RC(e2ee_dag_add_local(d, "G", NULL, 1, &out, g), E2EE_OK);
    CHECK(out && strcmp(out, "{\"content\":\"G\",\"parents\":[],\"nonce\":0,\"timestamp\":1,\"pubkey\":null}") == 0);
    e2ee_string_free(out);
    CHECK(e2ee_dag_tip_count(d) == 1);

    mk_note(js, sizeof js, "A", g, NULL); CHECK_RC(e2ee_dag_insert_json(d, js, a), E2EE_OK);
    mk_note(js, sizeof js, "B", g, NULL); CHECK_RC(e2ee_dag_insert_json(d, js, b), E2EE_OK);
    mk_note(js, sizeof js, "C", g, NULL); CHECK_RC(e2ee_dag_insert_json(d, js, c), E2EE_OK);
    CHECK(e2ee_dag_count(d) == 4 && e2ee_dag_tip_count(d) == 3);   /* G no longer a tip */

    /* k=2 distinct parents among {A,B,C}; tips 3 -> 2 */
    char h[65];
    CHECK_RC(e2ee_dag_add_local(d, "D", NULL, 2, &out, h), E2EE_OK);
    ej_value *root;
    const ej_value *ps = json_get(out, "parents", &root);
    CHECK(ps && ps->type == EJ_ARR && ps->n == 2);
    if (ps && ps->n == 2) {
        const char *p0 = ps->items[0]->str, *p1 = ps->items[1]->str;
        CHECK(strcmp(p0, p1) != 0);
        CHECK(!strcmp(p0, a) || !strcmp(p0, b) || !strcmp(p0, c));
        CHECK(!strcmp(p1, a) || !strcmp(p1, b) || !strcmp(p1, c));
    }
    ej_free(root);
    e2ee_string_free(out);
    CHECK(e2ee_dag_tip_count(d) == 2);
    CHECK_RC(e2ee_dag_add_local(d, "E", NULL, 3, NULL, h), E2EE_OK);  /* consumes both tips */
    CHECK(e2ee_dag_tip_count(d) == 1);
    CHECK_RC(e2ee_dag_add_local(d, "F", NULL, 4, &out, h), E2EE_OK);  /* single tip -> 1 parent */
    ps = json_get(out, "parents", &root);
    CHECK(ps && ps->n == 1);
    ej_free(root);
    e2ee_string_free(out);
    e2ee_dag_free(d);

    /* uniformity smoke test: over many trials every one of 3 tips gets picked */
    int seen[3] = {0};
    for (int t = 0; t < 60; t++) {
        e2ee_dag *e = NULL;
        CHECK_RC(e2ee_dag_create(0, &e), E2EE_OK);
        e2ee_dag_add_local(e, "G", NULL, 1, NULL, g);
        mk_note(js, sizeof js, "A", g, NULL); e2ee_dag_insert_json(e, js, a);
        mk_note(js, sizeof js, "B", g, NULL); e2ee_dag_insert_json(e, js, b);
        mk_note(js, sizeof js, "C", g, NULL); e2ee_dag_insert_json(e, js, c);
        e2ee_dag_add_local(e, "D", NULL, 2, &out, h);
        seen[0] += strstr(out, a) != NULL;
        seen[1] += strstr(out, b) != NULL;
        seen[2] += strstr(out, c) != NULL;
        e2ee_string_free(out);
        e2ee_dag_free(e);
    }
    CHECK(seen[0] > 0 && seen[1] > 0 && seen[2] > 0 && seen[0] + seen[1] + seen[2] == 120);
}

static void test_missing_parents(void)
{
    e2ee_dag *d = NULL;
    char p[65], ch[65], js[512], *canon = NULL, *out = NULL;
    CHECK_RC(e2ee_dag_create(0, &d), E2EE_OK);
    char parent_js[512];
    mk_note(parent_js, sizeof parent_js, "parent", NULL, NULL);
    CHECK_RC(e2ee_dag_canonical(parent_js, &canon, p), E2EE_OK);   /* its hash, without inserting */
    e2ee_string_free(canon);

    const char *fake = H64("e");
    mk_note(js, sizeof js, "child", p, fake);
    CHECK_RC(e2ee_dag_insert_json(d, js, ch), E2EE_OK);           /* unknown parents allowed */
    CHECK(e2ee_dag_count(d) == 1 && e2ee_dag_tip_count(d) == 1);
    CHECK(!e2ee_dag_has(d, p) && !e2ee_dag_has(d, fake));
    CHECK_RC(e2ee_dag_missing_parents_json(d, &out), E2EE_OK);
    char want[256];
    const char *lo = strcmp(p, fake) < 0 ? p : fake, *hi = lo == p ? fake : p;
    snprintf(want, sizeof want, "{\"hashes\":[\"%s\",\"%s\"]}", lo, hi);
    CHECK(out && strcmp(out, want) == 0);
    e2ee_string_free(out);

    /* parent arrives later: no longer missing, and it is NOT a tip (already has a child) */
    CHECK_RC(e2ee_dag_insert_json(d, parent_js, p), E2EE_OK);
    CHECK(e2ee_dag_count(d) == 2 && e2ee_dag_tip_count(d) == 1);
    CHECK_RC(e2ee_dag_missing_parents_json(d, &out), E2EE_OK);
    snprintf(want, sizeof want, "{\"hashes\":[\"%s\"]}", fake);
    CHECK(out && strcmp(out, want) == 0);
    e2ee_string_free(out);

    /* a second child of the same missing parent does not duplicate it */
    mk_note(js, sizeof js, "child2", fake, NULL);
    CHECK_RC(e2ee_dag_insert_json(d, js, ch), E2EE_OK);
    CHECK_RC(e2ee_dag_missing_parents_json(d, &out), E2EE_OK);
    CHECK(out && strcmp(out, want) == 0);
    e2ee_string_free(out);
    CHECK(e2ee_dag_tip_count(d) == 2);
    e2ee_dag_free(d);
}

/* ------------------------------------------------------------ listing / bulk / persistence */

static void test_listing_and_bulk(void)
{
    e2ee_dag *d = NULL;
    char h1[65], h2[65], h3[65], *out = NULL;
    CHECK_RC(e2ee_dag_create(2, &d), E2EE_OK);
    CHECK_RC(e2ee_dag_add_local(d, "one", PK_AB, 10, NULL, h1), E2EE_OK);
    CHECK_RC(e2ee_dag_add_local(d, "two", PK_CD, 11, NULL, h2), E2EE_OK);
    CHECK_RC(e2ee_dag_add_local(d, "three", PK_AB, 12, NULL, h3), E2EE_OK);

    CHECK_RC(e2ee_dag_inventory_json(d, &out), E2EE_OK);
    char want[512];
    snprintf(want, sizeof want, "{\"hashes\":[\"%s\",\"%s\",\"%s\"]}", h1, h2, h3);
    CHECK(out && strcmp(out, want) == 0);
    e2ee_string_free(out);

    ej_value *root;
    CHECK_RC(e2ee_dag_notes_json(d, PK_AB, &out), E2EE_OK);
    const ej_value *notes = json_get(out, "notes", &root);
    CHECK(notes && notes->type == EJ_OBJ && notes->n == 2 &&
          !strcmp(notes->keys[0], h1) && !strcmp(notes->keys[1], h3));
    ej_free(root);
    e2ee_string_free(out);
    CHECK_RC(e2ee_dag_notes_json(d, "nope", &out), E2EE_OK);
    CHECK(out && strcmp(out, "{\"notes\":{}}") == 0);
    e2ee_string_free(out);

    char *all = NULL;
    CHECK_RC(e2ee_dag_notes_json(d, NULL, &all), E2EE_OK);
    notes = json_get(all, "notes", &root);
    CHECK(notes && notes->n == 3);
    ej_free(root);

    /* get_notes: duplicates, unknown and malformed hashes */
    char req[512];
    snprintf(req, sizeof req, "{\"hashes\":[\"%s\",\"%s\",\"%s\",\"zz\"]}", h2, h2, H64("f"));
    CHECK_RC(e2ee_dag_get_notes_json(d, req, &out), E2EE_OK);
    notes = json_get(out, "notes", &root);
    CHECK(notes && notes->n == 1 && !strcmp(notes->keys[0], h2));
    ej_free(root);
    e2ee_string_free(out);
    CHECK_RC(e2ee_dag_get_notes_json(d, "{\"hashes\":[1]}", &out), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_dag_get_notes_json(d, "{\"h\":[]}", &out), E2EE_ERR_FORMAT);
    CHECK(out == NULL);

    /* bulk into a fresh DAG: /getnotesjson shape */
    e2ee_dag *e = NULL;
    int rej = -1;
    CHECK_RC(e2ee_dag_create(2, &e), E2EE_OK);
    CHECK(e2ee_dag_insert_many_json(e, all, &rej) == 3 && rej == 0);
    CHECK(e2ee_dag_insert_many_json(e, all, &rej) == 0 && rej == 0);   /* idempotent */
    CHECK(e2ee_dag_count(e) == 3 && e2ee_dag_tip_count(e) == 1);
    char *all2 = NULL;
    CHECK_RC(e2ee_dag_notes_json(e, NULL, &all2), E2EE_OK);
    CHECK(all2 && strcmp(all, all2) == 0);                               /* deterministic output */
    e2ee_string_free(all2);
    e2ee_dag_free(e);

    /* mixed valid / invalid, dict shape: wrong key, bad field, bad PoW, valid */
    char *n1 = NULL, *mixed = malloc(strlen(all) + 1024);
    CHECK_RC(e2ee_dag_get_notes_json(d, "{\"hashes\":[]}", &n1), E2EE_OK);
    CHECK(n1 && strcmp(n1, "{\"notes\":{}}") == 0);
    e2ee_string_free(n1);
    /* reuse `all` body: {"notes":{h1:{..},h2:{..},h3:{..}}} -> append three bad entries */
    size_t L = strlen(all);
    memcpy(mixed, all, L - 2);
    mixed[L - 2] = '\0';
    strcat(mixed, ",\"" H64("1") "\":{\"content\":\"x\",\"timestamp\":1}");      /* key != hash or no PoW */
    strcat(mixed, ",\"" H64("2") "\":{\"content\":5,\"timestamp\":1}");          /* bad type */
    strcat(mixed, ",\"k\":[]}}");                                                /* not an object */
    CHECK_RC(e2ee_dag_create(2, &e), E2EE_OK);
    CHECK(e2ee_dag_insert_many_json(e, mixed, &rej) == 3 && rej == 3);
    e2ee_dag_free(e);

    /* array shape, with a note filed under its real hash but in a different DAG difficulty */
    snprintf(mixed, strlen(all) + 1024, "{\"notes\":[%s,{\"content\":\"x\"},7]}", GENESIS_PY);
    CHECK_RC(e2ee_dag_create(3, &e), E2EE_OK);
    CHECK(e2ee_dag_insert_many_json(e, mixed, &rej) == 1 && rej == 2);
    CHECK(e2ee_dag_insert_many_json(e, "{\"notes\":5}", &rej) == E2EE_ERR_FORMAT);
    CHECK(e2ee_dag_insert_many_json(e, "[]", NULL) == E2EE_ERR_FORMAT);
    CHECK(e2ee_dag_insert_many_json(e, "{\"notes\":[]}", NULL) == 0);
    e2ee_dag_free(e);
    free(mixed);
    e2ee_string_free(all);
    e2ee_dag_free(d);
}

static void test_persistence(void)
{
    e2ee_dag *d = NULL, *r = NULL;
    char h[65], js[512], *s1 = NULL, *s2 = NULL;
    CHECK_RC(e2ee_dag_create(2, &d), E2EE_OK);
    for (int i = 0; i < 6; i++) {
        char c[32];
        snprintf(c, sizeof c, "n%d \xc3\xa9", i);
        CHECK_RC(e2ee_dag_add_local(d, c, i & 1 ? PK_CD : NULL, 100 + i, NULL, h), E2EE_OK);
    }
    /* plus a Python-mined difficulty-3 note (meets difficulty 2 as well) */
    CHECK_RC(e2ee_dag_insert_json(d, GENESIS_PY, h), E2EE_OK);
    CHECK_RC(e2ee_dag_serialize(d, &s1), E2EE_OK);
    CHECK(s1 && strncmp(s1, "{\"version\":1,\"difficulty\":2,\"notes\":[", 37) == 0);
    CHECK_RC(e2ee_dag_deserialize(s1, 2, &r), E2EE_OK);
    CHECK(r && e2ee_dag_count(r) == e2ee_dag_count(d) && e2ee_dag_tip_count(r) == e2ee_dag_tip_count(d));
    CHECK_RC(e2ee_dag_serialize(r, &s2), E2EE_OK);
    CHECK(s1 && s2 && strcmp(s1, s2) == 0);
    e2ee_string_free(s2);
    e2ee_dag_free(r);

    /* stricter difficulty on load -> rejected (a 2-zero note fails with overwhelming probability;
       the Python note alone passes 3, so check with 5) */
    r = (e2ee_dag *)1;
    CHECK_RC(e2ee_dag_deserialize(s1, 5, &r), E2EE_ERR_AUTH);
    CHECK(r == NULL);
    /* tampered store: flip a content char */
    char *t = strstr(s1, "n3 ");
    CHECK(t != NULL);
    if (t) {
        t[1] = '9';
        CHECK_RC(e2ee_dag_deserialize(s1, 2, &r), E2EE_ERR_AUTH);
    }
    CHECK_RC(e2ee_dag_deserialize("{\"version\":2,\"notes\":[]}", 2, &r), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_dag_deserialize("{\"notes\":[],\"notes\":[]}", 2, &r), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_dag_deserialize("{", 2, &r), E2EE_ERR_FORMAT);
    e2ee_string_free(s1);

    /* Python NoteDAG.to_json shape (indent=2, dict keyed by hash) loads too */
    snprintf(js, sizeof js, "{\n  \"difficulty\": 3,\n  \"strategy\": \"uniform\",\n  \"notes\": {\n    \"%s\": %s\n  }\n}",
             GENESIS_PY_HASH, GENESIS_PY);
    CHECK_RC(e2ee_dag_deserialize(js, 3, &r), E2EE_OK);
    CHECK(r && e2ee_dag_count(r) == 1 && e2ee_dag_has(r, GENESIS_PY_HASH));
    e2ee_dag_free(r);

    /* empty DAG round-trip */
    e2ee_dag *z = NULL;
    CHECK_RC(e2ee_dag_create(3, &z), E2EE_OK);
    CHECK_RC(e2ee_dag_serialize(z, &s1), E2EE_OK);
    CHECK(s1 && strcmp(s1, "{\"version\":1,\"difficulty\":3,\"notes\":[]}") == 0);
    CHECK_RC(e2ee_dag_deserialize(s1, 3, &r), E2EE_OK);
    CHECK(r && e2ee_dag_count(r) == 0);
    e2ee_dag_free(r);
    e2ee_string_free(s1);
    e2ee_dag_free(z);
    e2ee_dag_free(d);
}

static void test_args(void)
{
    char *out = (char *)1, h[65];
    CHECK_RC(e2ee_dag_create(3, NULL), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_insert_json(NULL, "{}", h), E2EE_ERR_ARG);
    CHECK_RC(e2ee_dag_inventory_json(NULL, &out), E2EE_ERR_ARG);
    CHECK(out == NULL);
    CHECK_RC(e2ee_dag_serialize(NULL, NULL), E2EE_ERR_ARG);
    CHECK(e2ee_dag_has(NULL, GENESIS_PY_HASH) == 0);
    CHECK(e2ee_dag_count(NULL) == 0 && e2ee_dag_tip_count(NULL) == 0);
    e2ee_dag_free(NULL);
    e2ee_string_free(NULL);
    e2ee_dag *d = NULL;
    CHECK_RC(e2ee_dag_create(3, &d), E2EE_OK);
    CHECK(e2ee_dag_has(d, "short") == 0);
    CHECK(e2ee_dag_has(d, NULL) == 0);
    CHECK(e2ee_dag_insert_many_json(d, NULL, NULL) == E2EE_ERR_ARG);
    e2ee_dag_free(d);
}

/* Many notes: forces several table resizes, exercises tip accounting at scale. */
static void test_scale(void)
{
    e2ee_dag *d = NULL;
    CHECK_RC(e2ee_dag_create(0, &d), E2EE_OK);
    char h[65], prev[65] = {0}, js[512];
    for (int i = 0; i < 2000; i++) {
        char c[16];
        snprintf(c, sizeof c, "s%d", i);
        if (i % 3 == 0) {
            CHECK_RC(e2ee_dag_add_local(d, c, NULL, i, NULL, h), E2EE_OK);
        } else {
            mk_note(js, sizeof js, c, prev[0] ? prev : NULL, NULL);
            CHECK_RC(e2ee_dag_insert_json(d, js, h), E2EE_OK);
        }
        memcpy(prev, h, 65);
    }
    CHECK(e2ee_dag_count(d) == 2000);
    CHECK(e2ee_dag_tip_count(d) >= 1);
    char *s = NULL;
    e2ee_dag *r = NULL;
    CHECK_RC(e2ee_dag_serialize(d, &s), E2EE_OK);
    CHECK_RC(e2ee_dag_deserialize(s, 0, &r), E2EE_OK);
    CHECK(r && e2ee_dag_count(r) == 2000 && e2ee_dag_tip_count(r) == e2ee_dag_tip_count(d));
    e2ee_string_free(s);
    e2ee_dag_free(r);
    e2ee_dag_free(d);
}

int main(void)
{
    test_canonical_vectors();
    test_escaping();
    test_field_validation();
    test_insert_python_note();
    test_mining();
    test_tips_and_parents();
    test_missing_parents();
    test_listing_and_bulk();
    test_persistence();
    test_args();
    test_scale();
    printf("libe2ee DAG tests: %d checks, %d failures\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
