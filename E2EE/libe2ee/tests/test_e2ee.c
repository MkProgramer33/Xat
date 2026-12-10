/* libe2ee C unit tests: primitive vectors, Padmé, ratchet behaviour, transactional
   decrypt, serialization, MAX_SKIP. Links against the static library and uses the
   internal header for primitive-level checks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "e2ee.h"
#include "e2ee_internal.h"

static int g_checks, g_fail;

#define CHECK(cond) do { g_checks++; if (!(cond)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_RC(expr, want) do { int rc_ = (expr); g_checks++; if (rc_ != (want)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s = %d (%s), want %d\n", __FILE__, __LINE__, #expr, rc_, \
            e2ee_strerror(rc_), (want)); } } while (0)

static size_t unhex(const char *hex, uint8_t *out)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static int eq_hex(const uint8_t *got, size_t len, const char *hex)
{
    uint8_t want[512];
    size_t n = unhex(hex, want);
    return n == len && memcmp(got, want, len) == 0;
}

/* ------------------------------------------------------------ primitives */

static void test_sha256(void)
{
    uint8_t out[32];
    e2ee_sha256((const uint8_t *)"abc", 3, out);
    CHECK(eq_hex(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    e2ee_sha256((const uint8_t *)"", 0, out);
    CHECK(eq_hex(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    e2ee_sha256((const uint8_t *)m, strlen(m), out);
    CHECK(eq_hex(out, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

static void test_hmac(void)
{
    /* RFC 4231 test cases 1, 2 and 6 */
    uint8_t key[131], out[32];
    memset(key, 0x0b, 20);
    e2ee_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    CHECK(eq_hex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    e2ee_hmac_sha256((const uint8_t *)"Jefe", 4,
                     (const uint8_t *)"what do ya want for nothing?", 28, out);
    CHECK(eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    memset(key, 0xaa, 131);
    const char *d6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    e2ee_hmac_sha256(key, 131, (const uint8_t *)d6, strlen(d6), out);
    CHECK(eq_hex(out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    /* split variant must agree */
    uint8_t out2[32];
    e2ee_hmac_sha256_2(key, 131, (const uint8_t *)d6, 10, (const uint8_t *)d6 + 10, strlen(d6) - 10, out2);
    CHECK(memcmp(out, out2, 32) == 0);
}

static void test_hkdf(void)
{
    uint8_t ikm[80], salt[80], info[80], okm[82], okm2[82];
    /* RFC 5869 A.1 */
    memset(ikm, 0x0b, 22);
    size_t sl = unhex("000102030405060708090a0b0c", salt);
    size_t il = unhex("f0f1f2f3f4f5f6f7f8f9", info);
    CHECK_RC(e2ee_hkdf(salt, sl, ikm, 22, info, il, okm, 42), E2EE_OK);
    CHECK(eq_hex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                          "34007208d5b887185865"));
    /* RFC 5869 A.2 */
    for (int i = 0; i < 80; i++) { ikm[i] = (uint8_t)i; salt[i] = (uint8_t)(0x60 + i); info[i] = (uint8_t)(0xb0 + i); }
    CHECK_RC(e2ee_hkdf(salt, 80, ikm, 80, info, 80, okm, 82), E2EE_OK);
    CHECK(eq_hex(okm, 82, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                          "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                          "cc30c58179ec3e87c14c01d5c1f3434f1d87"));
    /* RFC 5869 A.3: empty salt and info; salt=NULL (Python salt=None) must match */
    memset(ikm, 0x0b, 22);
    CHECK_RC(e2ee_hkdf(salt, 0, ikm, 22, NULL, 0, okm, 42), E2EE_OK);
    CHECK(eq_hex(okm, 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                          "9d201395faa4b61a96c8"));
    CHECK_RC(e2ee_hkdf(NULL, 0, ikm, 22, NULL, 0, okm2, 42), E2EE_OK);
    CHECK(memcmp(okm, okm2, 42) == 0);
    /* limits */
    CHECK_RC(e2ee_hkdf(NULL, 0, ikm, 22, NULL, 0, okm, 0), E2EE_ERR_ARG);
}

static void test_aes(void)
{
    /* NIST SP 800-38A F.2.5 (first block); our API adds one PKCS7 block. */
    uint8_t key[32], iv[16], pt[16], ct[48], back[48];
    size_t clen = 0, blen = 0;
    unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key);
    unhex("000102030405060708090a0b0c0d0e0f", iv);
    unhex("6bc1bee22e409f96e93d7e117393172a", pt);
    CHECK_RC(e2ee_aes256_cbc_encrypt(key, iv, pt, 16, ct, &clen), E2EE_OK);
    CHECK(clen == 32);
    CHECK(eq_hex(ct, 16, "f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    CHECK_RC(e2ee_aes256_cbc_decrypt(key, iv, ct, clen, back, &blen), E2EE_OK);
    CHECK(blen == 16 && memcmp(back, pt, 16) == 0);
    CHECK_RC(e2ee_aes256_cbc_decrypt(key, iv, ct, 15, back, &blen), E2EE_ERR_CRYPTO);
}

static void test_x25519(void)
{
    /* RFC 7748 section 6.1 */
    uint8_t a[32], b[32], pa[32], pb[32], s1[32], s2[32], zero[32] = {0};
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a);
    unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b);
    e2ee_x25519_pub(a, pa);
    e2ee_x25519_pub(b, pb);
    CHECK(eq_hex(pa, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    CHECK(eq_hex(pb, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    CHECK_RC(e2ee_x25519(a, pb, s1), E2EE_OK);
    CHECK_RC(e2ee_x25519(b, pa, s2), E2EE_OK);
    CHECK(eq_hex(s1, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    CHECK(memcmp(s1, s2, 32) == 0);
    CHECK_RC(e2ee_x25519(a, zero, s1), E2EE_ERR_CRYPTO);   /* low-order point rejected */
}

/* ------------------------------------------------------------------ Padmé */

static void test_padme(void)
{
    /* {L, Python _padme_size(L), len(Python _pad(b'x'*L))} */
    static const uint64_t v[][3] = {
        {0,0,64},{1,1,64},{2,2,64},{3,3,64},{7,7,64},{8,8,64},{9,10,64},{15,16,64},{16,16,64},
        {17,18,64},{31,32,64},{33,36,64},{59,60,64},{60,60,64},{61,64,72},{63,64,72},{64,64,72},
        {65,72,72},{100,104,104},{127,128,144},{128,128,144},{129,144,144},{255,256,272},
        {256,256,272},{257,272,272},{1000,1024,1024},{1023,1024,1088},{1025,1088,1088},
        {4097,4352,4352},{12345,12800,12800},{65537,67584,67584},{1048577,1081344,1081344},
        {16777217,17301504,17301504}};
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        CHECK(e2ee_padme_size(v[i][0]) == v[i][1]);
        CHECK(e2ee_pad_len((size_t)v[i][0]) == v[i][2]);
    }
    /* round trip incl. layout */
    for (size_t L = 0; L < 300; L += 7) {
        uint8_t data[300], padded[400];
        const uint8_t *back; size_t blen;
        for (size_t j = 0; j < L; j++) data[j] = (uint8_t)(j * 31 + 7);
        size_t plen = e2ee_pad_len(L);
        CHECK_RC(e2ee_pad(data, L, padded, plen), E2EE_OK);
        CHECK(padded[0] == 0 && padded[1] == 0 && padded[2] == (uint8_t)(L >> 8) && padded[3] == (uint8_t)L);
        int zeros = 1;
        for (size_t j = 4 + L; j < plen; j++) zeros &= padded[j] == 0;
        CHECK(zeros);
        CHECK_RC(e2ee_unpad(padded, plen, &back, &blen), E2EE_OK);
        CHECK(blen == L && memcmp(back, data, L) == 0);
    }
    uint8_t bad[8] = {0, 0, 0, 5, 1, 2, 3, 4};
    const uint8_t *b; size_t bl;
    CHECK_RC(e2ee_unpad(bad, 8, &b, &bl), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_unpad(bad, 3, &b, &bl), E2EE_ERR_FORMAT);
}

/* ------------------------------------------------------------- sessions */

typedef struct { uint8_t *hdr, *ct; size_t hlen, clen; uint8_t addr[32], next[32]; } msg_t;

static void msg_free(msg_t *m)
{
    e2ee_buffer_free(m->hdr, m->hlen);
    e2ee_buffer_free(m->ct, m->clen);
    memset(m, 0, sizeof *m);
}

/* Encrypt and commit (as the app does after a successful POST). */
static int enc(e2ee_session *s, const char *text, msg_t *m)
{
    memset(m, 0, sizeof *m);
    int rc = e2ee_encrypt(s, (const uint8_t *)text, strlen(text), &m->hdr, &m->hlen,
                          &m->ct, &m->clen, m->addr, m->next);
    if (rc == E2EE_OK) {
        uint8_t cur[32];
        e2ee_session_send_address(s, cur);
        CHECK(memcmp(cur, m->addr, 32) == 0);            /* send address not advanced yet */
        e2ee_commit_send(s, m->next);
    }
    return rc;
}

static int dec_expect(e2ee_session *s, const msg_t *m, const char *text)
{
    uint8_t *pt = NULL; size_t plen = 0;
    int rc = e2ee_decrypt(s, m->hdr, m->hlen, m->ct, m->clen, &pt, &plen);
    if (rc == E2EE_OK) {
        CHECK(plen == strlen(text) && memcmp(pt, text, plen) == 0);
        e2ee_buffer_free(pt, plen);
    }
    return rc;
}

/* In-order exchange: checks the PBB address agreement at every step (unless
   check_addr is 0, see test_serialize). */
static void exchange_ex(e2ee_session *from, e2ee_session *to, const char *text, int check_addr)
{
    msg_t m;
    uint8_t r[32], sa[32];
    e2ee_session_recv_address(to, r);
    CHECK_RC(enc(from, text, &m), E2EE_OK);
    if (check_addr) CHECK(memcmp(m.addr, r, 32) == 0); /* written where the peer reads */
    CHECK_RC(dec_expect(to, &m, text), E2EE_OK);
    e2ee_session_recv_address(to, r);
    e2ee_session_send_address(from, sa);
    if (check_addr) CHECK(memcmp(r, m.next, 32) == 0 && memcmp(r, sa, 32) == 0);
    msg_free(&m);
}

static void exchange(e2ee_session *from, e2ee_session *to, const char *text)
{
    exchange_ex(from, to, text, 1);
}

static void snapshot(const e2ee_session *s, uint8_t **buf, size_t *len)
{
    CHECK_RC(e2ee_session_serialize(s, buf, len), E2EE_OK);
}

static int same_state(const e2ee_session *s, const uint8_t *buf, size_t len)
{
    uint8_t *now; size_t nlen;
    if (e2ee_session_serialize(s, &now, &nlen) != E2EE_OK) return 0;
    int same = nlen == len && memcmp(now, buf, len) == 0;
    e2ee_buffer_free(now, nlen);
    return same;
}

static void new_pair(e2ee_session **bob, e2ee_session **alice)
{
    uint8_t inv[E2EE_INVITE_LEN];
    CHECK_RC(e2ee_invite_create(inv, bob), E2EE_OK);
    CHECK_RC(e2ee_invite_accept(inv, sizeof inv, alice), E2EE_OK);
}

static void test_invite_and_roles(void)
{
    uint8_t inv[E2EE_INVITE_LEN], a[32], b[32];
    e2ee_session *bob, *alice, *x = NULL;
    CHECK_RC(e2ee_invite_create(inv, &bob), E2EE_OK);
    CHECK(inv[0] == 0x01);
    CHECK_RC(e2ee_invite_accept(inv, sizeof inv - 1, &x), E2EE_ERR_FORMAT);
    inv[0] = 0x02;
    CHECK_RC(e2ee_invite_accept(inv, sizeof inv, &x), E2EE_ERR_FORMAT);
    inv[0] = 0x01;
    uint8_t lo[E2EE_INVITE_LEN];
    memcpy(lo, inv, sizeof lo);
    memset(lo + 97, 0, 32);                              /* low-order Bob key */
    CHECK_RC(e2ee_invite_accept(lo, sizeof lo, &x), E2EE_ERR_CRYPTO);
    CHECK(x == NULL);
    CHECK_RC(e2ee_invite_accept(inv, sizeof inv, &alice), E2EE_OK);

    CHECK(e2ee_session_is_initiator(alice) == 1 && e2ee_session_is_initiator(bob) == 0);
    CHECK(e2ee_session_can_send(alice) == 1 && e2ee_session_can_send(bob) == 0);
    e2ee_session_send_address(alice, a); e2ee_session_recv_address(bob, b);
    CHECK(memcmp(a, b, 32) == 0);
    e2ee_session_send_address(bob, a); e2ee_session_recv_address(alice, b);
    CHECK(memcmp(a, b, 32) == 0);
    e2ee_session_send_address(alice, a); e2ee_session_send_address(bob, b);
    CHECK(memcmp(a, b, 32) != 0);

    msg_t m;
    CHECK_RC(enc(bob, "too early", &m), E2EE_ERR_STATE);  /* Bob has no CKs yet */
    exchange(alice, bob, "hello");                          /* automatic first hello */
    CHECK(e2ee_session_can_send(bob) == 1);
    exchange(bob, alice, "hi alice");
    exchange(alice, bob, "");                               /* empty plaintext */
    CHECK(m.hdr == NULL && m.ct == NULL);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
    e2ee_session_free(NULL);
    e2ee_buffer_free(NULL, 10);
}

static void test_wire_sizes(void)
{
    e2ee_session *bob, *alice;
    new_pair(&bob, &alice);
    msg_t m;
    CHECK_RC(enc(alice, "hello", &m), E2EE_OK);
    CHECK(m.hlen == 96);
    CHECK(m.clen == 80 + 32);         /* pad 64 -> PKCS7 80 -> + tag */
    msg_free(&m);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
}

static void test_many_flips(void)
{
    e2ee_session *bob, *alice;
    char buf[64];
    new_pair(&bob, &alice);
    exchange(alice, bob, "hello");
    for (int i = 0; i < 200; i++) {
        snprintf(buf, sizeof buf, "b->a %d", i);
        exchange(bob, alice, buf);
        int burst = i % 4;                                /* bursts on the same chain */
        for (int k = 0; k <= burst; k++) {
            snprintf(buf, sizeof buf, "a->b %d.%d", i, k);
            exchange(alice, bob, buf);
        }
    }
    CHECK(bob->dr.n_skipped == 0 && alice->dr.n_skipped == 0);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
}

static void test_out_of_order(void)
{
    e2ee_session *bob, *alice;
    msg_t a1, a2, a3, b0, x1, x2;
    new_pair(&bob, &alice);
    exchange(alice, bob, "hello");

    /* same chain: deliver 2 then 1 */
    CHECK_RC(enc(alice, "one", &x1), E2EE_OK);
    CHECK_RC(enc(alice, "two", &x2), E2EE_OK);
    CHECK_RC(dec_expect(bob, &x2, "two"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 1);
    CHECK_RC(dec_expect(bob, &x1, "one"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 0);
    CHECK_RC(dec_expect(bob, &x1, "one"), E2EE_ERR_AUTH);   /* replay rejected */
    msg_free(&x1); msg_free(&x2);

    /* across a DH ratchet: a1,a2 lost until after a3 (new chain, pn=...) */
    CHECK_RC(enc(alice, "a1", &a1), E2EE_OK);
    CHECK_RC(enc(alice, "a2", &a2), E2EE_OK);
    CHECK_RC(enc(bob, "b0", &b0), E2EE_OK);
    CHECK_RC(dec_expect(alice, &b0, "b0"), E2EE_OK);
    CHECK_RC(enc(alice, "a3", &a3), E2EE_OK);
    CHECK_RC(dec_expect(bob, &a3, "a3"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 2);
    CHECK_RC(dec_expect(bob, &a2, "a2"), E2EE_OK);
    CHECK_RC(dec_expect(bob, &a1, "a1"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 0);
    msg_free(&a1); msg_free(&a2); msg_free(&a3); msg_free(&b0);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
}

static void test_tamper_rollback(void)
{
    e2ee_session *bob, *alice;
    msg_t m;
    uint8_t *snap; size_t slen;
    uint8_t *pt; size_t plen;
    new_pair(&bob, &alice);

    /* First message triggers Bob's DH ratchet: tampering must roll it back. */
    CHECK_RC(enc(alice, "hello", &m), E2EE_OK);
    snapshot(bob, &snap, &slen);
    m.ct[3] ^= 0x01;
    CHECK_RC(e2ee_decrypt(bob, m.hdr, m.hlen, m.ct, m.clen, &pt, &plen), E2EE_ERR_AUTH);
    CHECK(pt == NULL);
    CHECK(same_state(bob, snap, slen));
    m.ct[3] ^= 0x01;
    m.ct[m.clen - 1] ^= 0x80;                                  /* tag */
    CHECK_RC(e2ee_decrypt(bob, m.hdr, m.hlen, m.ct, m.clen, &pt, &plen), E2EE_ERR_AUTH);
    CHECK(same_state(bob, snap, slen));
    m.ct[m.clen - 1] ^= 0x80;
    m.hdr[20] ^= 0x04;                                         /* header body */
    CHECK_RC(e2ee_decrypt(bob, m.hdr, m.hlen, m.ct, m.clen, &pt, &plen), E2EE_ERR_AUTH);
    CHECK(same_state(bob, snap, slen));
    m.hdr[20] ^= 0x04;
    CHECK_RC(e2ee_decrypt(bob, m.hdr, m.hlen - 1, m.ct, m.clen, &pt, &plen), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_decrypt(bob, m.hdr, m.hlen, m.ct, m.clen - 1, &pt, &plen), E2EE_ERR_FORMAT);
    CHECK(same_state(bob, snap, slen));
    CHECK_RC(dec_expect(bob, &m, "hello"), E2EE_OK);          /* genuine still decrypts */
    CHECK(!same_state(bob, snap, slen));
    e2ee_buffer_free(snap, slen);
    msg_free(&m);

    /* Mid-chain message with skipped keys involved. */
    msg_t m1, m2;
    CHECK_RC(enc(alice, "m1", &m1), E2EE_OK);
    CHECK_RC(enc(alice, "m2", &m2), E2EE_OK);
    CHECK_RC(dec_expect(bob, &m2, "m2"), E2EE_OK);            /* m1 key now skipped */
    snapshot(bob, &snap, &slen);
    m1.ct[0] ^= 0xff;
    CHECK_RC(e2ee_decrypt(bob, m1.hdr, m1.hlen, m1.ct, m1.clen, &pt, &plen), E2EE_ERR_AUTH);
    CHECK(same_state(bob, snap, slen));                        /* skipped key kept */
    m1.ct[0] ^= 0xff;
    CHECK_RC(dec_expect(bob, &m1, "m1"), E2EE_OK);
    e2ee_buffer_free(snap, slen);
    msg_free(&m1); msg_free(&m2);

    /* Valid ratchet message whose Padmé framing is broken: unpad failure must roll back too. */
    exchange(bob, alice, "flip");
    uint8_t hdr[E2EE_ENC_HEADER_LEN], next[32], addr[32], bogus[64];
    uint8_t *ct; size_t clen;
    memset(bogus, 0xff, sizeof bogus);                         /* declared length 0xffffffff */
    e2ee_session_send_address(alice, addr);
    CHECK_RC(dr_encrypt(&alice->dr, bogus, sizeof bogus, addr, hdr, &ct, &clen, next), E2EE_OK);
    snapshot(bob, &snap, &slen);
    CHECK_RC(e2ee_decrypt(bob, hdr, sizeof hdr, ct, clen, &pt, &plen), E2EE_ERR_FORMAT);
    CHECK(same_state(bob, snap, slen));
    e2ee_buffer_free(snap, slen);
    e2ee_buffer_free(ct, clen);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
}

static void test_serialize(void)
{
    e2ee_session *bob, *alice, *bob2, *alice2;
    uint8_t *sb, *sa, *sb2; size_t lb, la, lb2;
    msg_t x1, x2;
    new_pair(&bob, &alice);

    /* Bob before first receive (CKs absent) */
    snapshot(bob, &sb, &lb);
    CHECK_RC(e2ee_session_deserialize(sb, lb, &bob2), E2EE_OK);
    CHECK(e2ee_session_can_send(bob2) == 0 && e2ee_session_is_initiator(bob2) == 0);
    CHECK(same_state(bob2, sb, lb));
    e2ee_session_free(bob);
    bob = bob2;
    e2ee_buffer_free(sb, lb);

    exchange(alice, bob, "hello");
    exchange(bob, alice, "hi");
    CHECK_RC(enc(alice, "skipme", &x1), E2EE_OK);
    CHECK_RC(enc(alice, "later", &x2), E2EE_OK);
    CHECK_RC(dec_expect(bob, &x2, "later"), E2EE_OK);          /* 1 skipped key in state */

    snapshot(bob, &sb, &lb);
    snapshot(alice, &sa, &la);
    CHECK_RC(e2ee_session_deserialize(sb, lb, &bob2), E2EE_OK);
    CHECK_RC(e2ee_session_deserialize(sa, la, &alice2), E2EE_OK);
    snapshot(bob2, &sb2, &lb2);
    CHECK(lb == lb2 && memcmp(sb, sb2, lb) == 0);
    CHECK(bob2->dr.n_skipped == 1);
    e2ee_session_free(bob);
    e2ee_session_free(alice);

    CHECK_RC(dec_expect(bob2, &x1, "skipme"), E2EE_OK);        /* skipped key survived */
    /* Like the Python reference, each next address is HKDF(mk, salt=current recv address), so
       out-of-order reception (x2 before x1) desynchronises the A->B address chain for
       good. On a real PBB this cannot happen: message n+1 can only be located after
       decrypting message n. So only B->A addresses are checked from here on. */
    for (int i = 0; i < 5; i++) {
        exchange(bob2, alice2, "after restore b");
        exchange_ex(alice2, bob2, "after restore a", 0);
    }

    /* corruption / version checks */
    e2ee_session *x = NULL;
    sb[lb / 2] ^= 1;
    CHECK_RC(e2ee_session_deserialize(sb, lb, &x), E2EE_ERR_FORMAT);
    sb[lb / 2] ^= 1;
    sb[4] = 0x02;
    CHECK_RC(e2ee_session_deserialize(sb, lb, &x), E2EE_ERR_FORMAT);
    CHECK_RC(e2ee_session_deserialize(sb, 10, &x), E2EE_ERR_FORMAT);
    CHECK(x == NULL);

    e2ee_buffer_free(sb, lb); e2ee_buffer_free(sa, la); e2ee_buffer_free(sb2, lb2);
    msg_free(&x1); msg_free(&x2);
    e2ee_session_free(bob2);
    e2ee_session_free(alice2);
}

static void test_max_skip(void)
{
    e2ee_session *bob, *alice;
    enum { N = 1002 };
    msg_t *ms = calloc(N + 1, sizeof *ms);
    uint8_t *snap; size_t slen;
    char buf[32];
    new_pair(&bob, &alice);
    exchange(alice, bob, "hello");                 /* Bob Nr = 1 */
    for (int i = 1; i <= N; i++) {                 /* n = 1 .. 1002 */
        snprintf(buf, sizeof buf, "m%d", i);
        CHECK_RC(enc(alice, buf, &ms[i]), E2EE_OK);
    }
    snapshot(bob, &snap, &slen);
    /* n=1002: Nr(1) + 1000 < 1002 -> refused, state unchanged */
    CHECK_RC(dec_expect(bob, &ms[1002], "m1002"), E2EE_ERR_SKIP);
    CHECK(same_state(bob, snap, slen));
    /* n=1001: 1 + 1000 < 1001 is false -> accepted, 1000 keys stored */
    CHECK_RC(dec_expect(bob, &ms[1001], "m1001"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 1000);
    CHECK_RC(dec_expect(bob, &ms[1002], "m1002"), E2EE_OK);
    CHECK_RC(dec_expect(bob, &ms[500], "m500"), E2EE_OK);
    CHECK_RC(dec_expect(bob, &ms[1], "m1"), E2EE_OK);
    CHECK(bob->dr.n_skipped == 998);
    for (int i = 1; i <= N; i++) msg_free(&ms[i]);
    free(ms);
    e2ee_buffer_free(snap, slen);
    e2ee_session_free(bob);
    e2ee_session_free(alice);
}

static void test_skipped_cap(void)
{
    /* The local total cap evicts the oldest entries instead of growing forever. */
    dr_state st;
    uint8_t hk[32] = {1}, mk[32] = {2};
    memset(&st, 0, sizeof st);
    for (uint32_t i = 0; i < E2EE_MAX_SKIPPED_TOTAL + 10; i++)
        CHECK_RC(dr_skipped_push(&st, hk, i, mk), E2EE_OK);
    CHECK(st.n_skipped == E2EE_MAX_SKIPPED_TOTAL);
    CHECK(st.skipped[0].n == 10);
    dr_wipe(&st);
}

static void test_strerror(void)
{
    for (int c = 0; c >= -8; c--) CHECK(strcmp(e2ee_strerror(c), "unknown error") != 0);
    CHECK(strcmp(e2ee_strerror(42), "unknown error") == 0);
}

int main(void)
{
    test_sha256();
    test_hmac();
    test_hkdf();
    test_aes();
    test_x25519();
    test_padme();
    test_invite_and_roles();
    test_wire_sizes();
    test_many_flips();
    test_out_of_order();
    test_tamper_rollback();
    test_serialize();
    test_max_skip();
    test_skipped_cap();
    test_strerror();
    printf("%d checks, %d failures\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
