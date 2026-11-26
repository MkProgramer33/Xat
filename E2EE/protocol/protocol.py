"""
Double Ratchet (Signal spec, Revision 4) — unified implementation.

Supports both the basic ratchet (Section 3) and the header-encryption
variant (Section 4) via the `header_encryption` flag.

Recommended algorithms per Section 7.2:
  X25519, HKDF-SHA256, HMAC-SHA256, AES-256-CBC + HMAC-SHA256.

For learning / reference. Not audited for production use.
"""

import os
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature


# ============================================================
# Crypto primitives (the spec's "external functions")
# ============================================================

def generate_dh():
    return X25519PrivateKey.generate()


def dh(priv, pub):
    return priv.exchange(pub)


def _pub_bytes(priv):
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _pub_bytes_of(pub):
    return pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kdf_rk(rk, dh_out):
    """Section 3: -> (root key, chain key)."""
    out = HKDF(hashes.SHA256(), 64, salt=rk,
               info=b"DoubleRatchet_RootKDF").derive(dh_out)
    return out[:32], out[32:]


def kdf_rk_he(rk, dh_out):
    """Section 4: -> (root key, chain key, next header key)."""
    out = HKDF(hashes.SHA256(), 96, salt=rk,
               info=b"DoubleRatchetHE_RootKDF").derive(dh_out)
    return out[:32], out[32:64], out[64:]


def kdf_ck(ck):
    """-> (next chain key, message key). HMAC with 0x02 / 0x01 constants."""
    if ck is None:
        raise ValueError("chain key is None — cannot ratchet")
    h = hmac.HMAC(ck, hashes.SHA256()); h.update(b"\x02"); next_ck = h.finalize()
    h = hmac.HMAC(ck, hashes.SHA256()); h.update(b"\x01"); mk = h.finalize()
    return next_ck, mk


# ---- message AEAD: AES-256-CBC + HMAC-SHA256 (Section 7.2) ----

def _msg_keys(mk):
    out = HKDF(hashes.SHA256(), 80, salt=bytes(32),
               info=b"DoubleRatchet_MsgKeys").derive(mk)
    return out[:32], out[32:64], out[64:]      # enc, auth, iv

def derive_next_address(mk, address):
    """Deriva la següent adreça de la PBB a partir de la clau de missatge i
    l'adreça anterior. Font única de veritat: tant encrypt (emissor) com
    decrypt (receptor) han de cridar aquesta mateixa funció perquè les dues
    bandes derivin bytes idèntics."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=address,
        info=b"PBB Protocol Next Address",
    ).derive(mk)

def encrypt(mk, plaintext, address, ad):
    ek, ak, iv = _msg_keys(mk)

    # --- xifra el text ---
    p = padding.PKCS7(128).padder()
    pt = p.update(plaintext) + p.finalize()
    enc = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
    ct = enc.update(pt) + enc.finalize()
    h = hmac.HMAC(ak, hashes.SHA256()); h.update(ad + ct)

    # --- deriva la següent adreça (mida fixa, sense padding) ---
    new_address = derive_next_address(mk, address)

    return ct + h.finalize(), new_address

def retrieve_address(mk, address):
    return derive_next_address(mk, address)

def decrypt(mk, ciphertext, ad):
    ek, ak, iv = _msg_keys(mk)
    ct, tag = ciphertext[:-32], ciphertext[-32:]
    h = hmac.HMAC(ak, hashes.SHA256()); h.update(ad + ct); h.verify(tag)
    dec = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(pt) + u.finalize()


# ============================================================
# Header
# ============================================================

class Header:
    __slots__ = ("dh", "pn", "n")

    def __init__(self, dh_pub_bytes, pn, n):
        self.dh = dh_pub_bytes      # 32 raw bytes of the ratchet public key
        self.pn = pn
        self.n = n

    def serialize(self):
        return self.dh + self.pn.to_bytes(4, "big") + self.n.to_bytes(4, "big")

    @classmethod
    def deserialize(cls, blob):
        return cls(blob[:32],
                   int.from_bytes(blob[32:36], "big"),
                   int.from_bytes(blob[36:40], "big"))


# ---- header AEAD (Section 4): reused key -> needs random IV ----

def _hk_keys(hk):
    out = HKDF(hashes.SHA256(), 64, salt=bytes(32),
               info=b"DoubleRatchetHE_HeaderKeys").derive(hk)
    return out[:32], out[32:]


def hencrypt(hk, header):
    ek, ak = _hk_keys(hk)
    iv = os.urandom(16)
    p = padding.PKCS7(128).padder()
    pt = p.update(header.serialize()) + p.finalize()
    enc = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
    body = iv + enc.update(pt) + enc.finalize()
    h = hmac.HMAC(ak, hashes.SHA256()); h.update(body)
    return body + h.finalize()


def hdecrypt(hk, ciphertext):
    """Returns a Header, or None if hk is None or authentication fails."""
    if hk is None:
        return None
    ek, ak = _hk_keys(hk)
    try:
        body, tag = ciphertext[:-32], ciphertext[-32:]
        h = hmac.HMAC(ak, hashes.SHA256()); h.update(body); h.verify(tag)
        iv, ct = body[:16], body[16:]
        dec = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor()
        pt = dec.update(ct) + dec.finalize()
        u = padding.PKCS7(128).unpadder()
        return Header.deserialize(u.update(pt) + u.finalize())
    except (InvalidSignature, ValueError):
        return None


# ============================================================
# The Double Ratchet
# ============================================================

class DoubleRatchet:
    MAX_SKIP = 1000

    def __init__(self, header_encryption=False):
        self.he = header_encryption
        # DH ratchet
        self.DHs = None          # our ratchet key pair (private key object)
        self.DHr = None          # their ratchet public key (public key object)
        # chains
        self.RK = None
        self.CKs = None
        self.CKr = None
        # counters
        self.Ns = 0
        self.Nr = 0
        self.PN = 0
        # header keys (only used when self.he)
        self.HKs = None
        self.HKr = None
        self.NHKs = None
        self.NHKr = None
        # skipped message keys
        #   basic mode: keyed by (dh_pub_bytes, n)
        #   HE mode:    keyed by (header_key_bytes, n)
        self.MKSKIPPED = {}

    # ---------- constructors ----------

    @classmethod
    def init_alice(cls, SK, bob_dh_public_key,
                   shared_hka=None, shared_nhkb=None,
                   header_encryption=False):
        self = cls(header_encryption)
        self.DHs = generate_dh()
        self.DHr = bob_dh_public_key
        if self.he:
            self.RK, self.CKs, self.NHKs = kdf_rk_he(SK, dh(self.DHs, self.DHr))
            self.HKs = shared_hka
            self.NHKr = shared_nhkb
        else:
            self.RK, self.CKs = kdf_rk(SK, dh(self.DHs, self.DHr))
        return self

    @classmethod
    def init_bob(cls, SK, bob_dh_key_pair,
                 shared_hka=None, shared_nhkb=None,
                 header_encryption=False):
        self = cls(header_encryption)
        self.DHs = bob_dh_key_pair
        self.RK = SK
        if self.he:
            self.NHKs = shared_nhkb
            self.NHKr = shared_hka
        return self

    # ---------- public API ----------

    def encrypt(self, plaintext, address, AD=b""):
        return self._encrypt_he(plaintext, address, AD) if self.he \
            else self._encrypt_basic(plaintext, address, AD)

    # Every field that decryption may mutate. Keys/DH objects are immutable
    # here (new ones are created, never modified), so holding references is
    # enough; MKSKIPPED is copied separately.
    _STATE_FIELDS = ("DHs", "DHr", "RK", "CKs", "CKr", "Ns", "Nr", "PN",
                     "HKs", "HKr", "NHKs", "NHKr")

    def _snapshot(self):
        snap = {f: getattr(self, f) for f in self._STATE_FIELDS}
        snap["MKSKIPPED"] = dict(self.MKSKIPPED)
        return snap

    def _restore(self, snap):
        for f in self._STATE_FIELDS:
            setattr(self, f, snap[f])
        self.MKSKIPPED = snap["MKSKIPPED"]

    def decrypt(self, header_or_enc, ciphertext, address, AD=b""):
        """
        Returns (plaintext, next_address).
        `address` is the address THIS message was read from; next_address is
        derived from this message's key and is where the NEXT message in the
        same direction will be written.

        Transactional: if decryption fails for ANY reason (bad header, bad MAC,
        too many skipped keys, ...) the receiver state is rolled back to what
        it was before the call and the exception is re-raised. A forged note
        (genuine header + junk ciphertext) therefore cannot desynchronize the
        session.
        """
        snap = self._snapshot()
        try:
            return self._decrypt_he(header_or_enc, ciphertext, address, AD) if self.he \
                else self._decrypt_basic(header_or_enc, ciphertext, address, AD)
        except BaseException:
            self._restore(snap)
            raise

    def retrieve_address(self, address):
        return retrieve_address(self.CKs, address)

    # ---------- basic mode (Section 3) ----------

    def _encrypt_basic(self, plaintext, address, AD):
        self.CKs, mk = kdf_ck(self.CKs)
        header = Header(_pub_bytes(self.DHs), self.PN, self.Ns)
        self.Ns += 1
        ad = self._concat(AD, header.serialize())
        return header, encrypt(mk, plaintext, address, ad)

    def _decrypt_basic(self, header, ciphertext, address, AD):
        # `address` is accepted for signature parity with header-encryption
        # mode; basic-mode decryption does not use it (see decrypt()).
        mk = self._try_skipped_basic(header)
        if mk is None:
            if self.DHr is None or header.dh != _pub_bytes_of(self.DHr):
                self._skip_basic(header.pn)
                self._dh_ratchet_basic(header)
            self._skip_basic(header.n)
            self.CKr, mk = kdf_ck(self.CKr)
            self.Nr += 1
        ad = self._concat(AD, header.serialize())
        return decrypt(mk, ciphertext, ad)

    def _try_skipped_basic(self, header):
        return self.MKSKIPPED.pop((header.dh, header.n), None)

    def _skip_basic(self, until):
        if self.Nr + self.MAX_SKIP < until:
            raise ValueError("too many skipped messages")
        if self.CKr is not None:
            while self.Nr < until:
                self.CKr, mk = kdf_ck(self.CKr)
                self.MKSKIPPED[(_pub_bytes_of(self.DHr), self.Nr)] = mk
                self.Nr += 1

    def _dh_ratchet_basic(self, header):
        self.PN = self.Ns
        self.Ns = 0
        self.Nr = 0
        self.DHr = X25519PublicKey.from_public_bytes(header.dh)
        self.RK, self.CKr = kdf_rk(self.RK, dh(self.DHs, self.DHr))
        self.DHs = generate_dh()
        self.RK, self.CKs = kdf_rk(self.RK, dh(self.DHs, self.DHr))

    # ---------- header-encryption mode (Section 4) ----------

    def _encrypt_he(self, plaintext, address, AD):
        self.CKs, mk = kdf_ck(self.CKs)
        header = Header(_pub_bytes(self.DHs), self.PN, self.Ns)
        enc_header = hencrypt(self.HKs, header)
        self.Ns += 1
        ad = self._concat(AD, enc_header)
        ct, next_address = encrypt(mk, plaintext, address, ad)
        return enc_header, ct, next_address

    def _decrypt_he(self, enc_header, ciphertext, address, AD):
        res = self._try_skipped_he(enc_header, ciphertext, address, AD)
        if res is not None:
            return res
        header, do_ratchet = self._decrypt_header(enc_header)
        if do_ratchet:
            self._skip_he(header.pn)
            self._dh_ratchet_he(header)
        self._skip_he(header.n)
        self.CKr, mk = kdf_ck(self.CKr)
        self.Nr += 1
        ad = self._concat(AD, enc_header)
        pt = decrypt(mk, ciphertext, ad)
        next_address = retrieve_address(mk, address)
        return pt, next_address

    def _try_skipped_he(self, enc_header, ciphertext, address, AD):
        for (hk, n), mk in list(self.MKSKIPPED.items()):
            header = hdecrypt(hk, enc_header)
            if header is not None and header.n == n:
                # Decrypt first; only consume the skipped key on success.
                ad = self._concat(AD, enc_header)
                pt = decrypt(mk, ciphertext, ad)
                del self.MKSKIPPED[(hk, n)]
                return pt, retrieve_address(mk, address)
        return None

    def _decrypt_header(self, enc_header):
        header = hdecrypt(self.HKr, enc_header)
        if header is not None:
            return header, False
        header = hdecrypt(self.NHKr, enc_header)
        if header is not None:
            return header, True
        raise ValueError("header decryption failed (neither HKr nor NHKr)")

    def _skip_he(self, until):
        if self.Nr + self.MAX_SKIP < until:
            raise ValueError("too many skipped messages")
        if self.CKr is not None:
            while self.Nr < until:
                self.CKr, mk = kdf_ck(self.CKr)
                self.MKSKIPPED[(self.HKr, self.Nr)] = mk
                self.Nr += 1

    def _dh_ratchet_he(self, header):
        self.PN = self.Ns
        self.Ns = 0
        self.Nr = 0
        self.HKs = self.NHKs
        self.HKr = self.NHKr
        self.DHr = X25519PublicKey.from_public_bytes(header.dh)
        self.RK, self.CKr, self.NHKr = kdf_rk_he(self.RK, dh(self.DHs, self.DHr))
        self.DHs = generate_dh()
        self.RK, self.CKs, self.NHKs = kdf_rk_he(self.RK, dh(self.DHs, self.DHr))

    # ---------- shared helper ----------

    @staticmethod
    def _concat(ad, header_bytes):
        # length-prefix ad so (ad, header) parses unambiguously
        return len(ad).to_bytes(4, "big") + ad + header_bytes


# ============================================================
# Demo / self-test
# ============================================================

def _run(header_encryption):
    label = "HEADER ENCRYPTION" if header_encryption else "BASIC"
    print(f"\n===== {label} =====")

    SK = os.urandom(32)
    bob_keys = generate_dh()

    if header_encryption:
        shared_hka = os.urandom(32)
        shared_nhkb = os.urandom(32)
        bob = DoubleRatchet.init_bob(
            SK, bob_keys, shared_hka, shared_nhkb, header_encryption=True)
        alice = DoubleRatchet.init_alice(
            SK, bob_keys.public_key(), shared_hka, shared_nhkb,
            header_encryption=True)
    else:
        bob = DoubleRatchet.init_bob(SK, bob_keys)
        alice = DoubleRatchet.init_alice(SK, bob_keys.public_key())

    AD = b"associated-data"

    h, c = alice.encrypt(b"hello bob", AD)
    assert bob.decrypt(h, c, AD) == b"hello bob"

    h, c = bob.encrypt(b"hi alice", AD)
    assert alice.decrypt(h, c, AD) == b"hi alice"

    h, c = alice.encrypt(b"how are you", AD)
    assert bob.decrypt(h, c, AD) == b"how are you"

    # out-of-order: send 3 & 4, deliver 4 then 3
    h3, c3 = alice.encrypt(b"msg 3", AD)
    h4, c4 = alice.encrypt(b"msg 4", AD)
    assert bob.decrypt(h4, c4, AD) == b"msg 4"     # skips & stores key for 3
    assert bob.decrypt(h3, c3, AD) == b"msg 3"     # recovered from MKSKIPPED

    # several back-and-forth ratchet flips
    for i in range(3):
        h, c = bob.encrypt(f"b->a {i}".encode(), AD)
        assert alice.decrypt(h, c, AD) == f"b->a {i}".encode()
        h, c = alice.encrypt(f"a->b {i}".encode(), AD)
        assert bob.decrypt(h, c, AD) == f"a->b {i}".encode()

    print("all assertions passed ✓")


if __name__ == "__main__":
    _run(header_encryption=False)
    _run(header_encryption=True)