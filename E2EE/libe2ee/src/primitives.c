/* Primitives: CommonCrypto (SHA-256, HMAC-SHA256, AES-256-CBC), HKDF (RFC 5869),
   Security.framework RNG, Monocypher X25519, constant-time helpers. */
#include <string.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonCryptor.h>
#include <Security/SecRandom.h>

#include "e2ee_internal.h"
#include "monocypher.h"

int e2ee_random(uint8_t *buf, size_t len)
{
    if (len == 0) return E2EE_OK;
    if (buf == NULL) return E2EE_ERR_ARG;
    if (SecRandomCopyBytes(kSecRandomDefault, len, buf) != errSecSuccess) {
        e2ee_wipe(buf, len);
        return E2EE_ERR_RNG;
    }
    return E2EE_OK;
}

void e2ee_wipe(void *p, size_t len)
{
    if (p != NULL && len != 0) crypto_wipe(p, len);   /* volatile-based, not elided */
}

int e2ee_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void e2ee_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    /* CC_LONG is 32-bit: feed in chunks. */
    while (len > 0) {
        CC_LONG chunk = len > 0x40000000u ? 0x40000000u : (CC_LONG)len;
        CC_SHA256_Update(&ctx, data, chunk);
        data += chunk;
        len -= chunk;
    }
    CC_SHA256_Final(out, &ctx);
    e2ee_wipe(&ctx, sizeof ctx);
}

void e2ee_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len, uint8_t out[32])
{
    CCHmac(kCCHmacAlgSHA256, key, key_len, data, data_len, out);
}

void e2ee_hmac_sha256_2(const uint8_t *key, size_t key_len,
                        const uint8_t *a, size_t a_len,
                        const uint8_t *b, size_t b_len, uint8_t out[32])
{
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA256, key, key_len);
    if (a_len) CCHmacUpdate(&ctx, a, a_len);
    if (b_len) CCHmacUpdate(&ctx, b, b_len);
    CCHmacFinal(&ctx, out);
    e2ee_wipe(&ctx, sizeof ctx);
}

int e2ee_hkdf(const uint8_t *salt, size_t salt_len,
              const uint8_t *ikm, size_t ikm_len,
              const uint8_t *info, size_t info_len,
              uint8_t *out, size_t out_len)
{
    static const uint8_t zero_salt[E2EE_HASH_LEN] = {0};
    uint8_t prk[E2EE_HASH_LEN], t[E2EE_HASH_LEN];
    CCHmacContext ctx;

    if (out == NULL || out_len == 0 || out_len > 255u * E2EE_HASH_LEN) return E2EE_ERR_ARG;
    if ((ikm == NULL && ikm_len) || (info == NULL && info_len)) return E2EE_ERR_ARG;
    if (salt == NULL) { salt = zero_salt; salt_len = sizeof zero_salt; }

    /* Extract: PRK = HMAC(salt, IKM) */
    CCHmac(kCCHmacAlgSHA256, salt, salt_len, ikm, ikm_len, prk);

    /* Expand: T(i) = HMAC(PRK, T(i-1) || info || i) */
    size_t done = 0;
    for (uint8_t i = 1; done < out_len; i++) {
        CCHmacInit(&ctx, kCCHmacAlgSHA256, prk, sizeof prk);
        if (i > 1) CCHmacUpdate(&ctx, t, sizeof t);
        if (info_len) CCHmacUpdate(&ctx, info, info_len);
        CCHmacUpdate(&ctx, &i, 1);
        CCHmacFinal(&ctx, t);
        size_t take = out_len - done < sizeof t ? out_len - done : sizeof t;
        memcpy(out + done, t, take);
        done += take;
    }
    e2ee_wipe(prk, sizeof prk);
    e2ee_wipe(t, sizeof t);
    e2ee_wipe(&ctx, sizeof ctx);
    return E2EE_OK;
}

static int aes_cbc(CCOperation op, const uint8_t key[32], const uint8_t iv[16],
                   const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len)
{
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(op, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 key, kCCKeySizeAES256, iv,
                                 in, in_len, out, in_len + kCCBlockSizeAES128, &moved);
    if (st != kCCSuccess) return E2EE_ERR_CRYPTO;
    *out_len = moved;
    return E2EE_OK;
}

int e2ee_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                            const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len)
{
    return aes_cbc(kCCEncrypt, key, iv, in, in_len, out, out_len);
}

int e2ee_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                            const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len)
{
    if (in_len == 0 || in_len % kCCBlockSizeAES128 != 0) return E2EE_ERR_CRYPTO;
    return aes_cbc(kCCDecrypt, key, iv, in, in_len, out, out_len);
}

void e2ee_x25519_pub(const uint8_t priv[32], uint8_t pub[32])
{
    crypto_x25519_public_key(pub, priv);
}

int e2ee_x25519_keygen(uint8_t priv[32], uint8_t pub[32])
{
    int rc = e2ee_random(priv, 32);
    if (rc != E2EE_OK) return rc;
    crypto_x25519_public_key(pub, priv);    /* RFC 7748 clamping applied internally */
    return E2EE_OK;
}

int e2ee_x25519(const uint8_t priv[32], const uint8_t pub[32], uint8_t out[32])
{
    static const uint8_t zero[32] = {0};
    crypto_x25519(out, priv, pub);
    if (e2ee_ct_equal(out, zero, 32)) {     /* low-order point: reject like OpenSSL */
        e2ee_wipe(out, 32);
        return E2EE_ERR_CRYPTO;
    }
    return E2EE_OK;
}
