"""
Transactional decryption tests for the Python reference Double Ratchet.

Run:  python3 test_transactional.py          (needs only `cryptography`)
      E2EE/libe2ee/.venv/bin/python test_transactional.py

Threat being tested: anyone can post a note to a public PBB address. An
attacker copies a genuine encrypted header and attaches a junk ciphertext.
Before the fix, the receiver's ratchet state (counters, chain keys, DH
ratchet, skipped keys) was advanced before the MAC was checked, so one such
forged note permanently desynchronized the session. After the fix,
DoubleRatchet.decrypt is transactional: a failure restores the exact prior
state, the genuine message still decrypts, and the conversation continues.
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from protocol import DoubleRatchet, generate_dh  # noqa: E402

AD = b"associated-data"


# ---------------------------------------------------------------- helpers

def make_he_pair():
    """Header-encryption session, as set up by main.py / the middleware."""
    SK = os.urandom(32)
    bob_dh = generate_dh()
    hka = os.urandom(32)
    nhkb = os.urandom(32)
    bob = DoubleRatchet.init_bob(SK, bob_dh, hka, nhkb, header_encryption=True)
    alice = DoubleRatchet.init_alice(SK, bob_dh.public_key(), hka, nhkb,
                                     header_encryption=True)
    return alice, bob


def make_basic_pair():
    SK = os.urandom(32)
    bob_dh = generate_dh()
    bob = DoubleRatchet.init_bob(SK, bob_dh)
    alice = DoubleRatchet.init_alice(SK, bob_dh.public_key())
    return alice, bob


def he_send(sender, address, text):
    """Returns (note_header, note_ciphertext, next_address)."""
    h, c, nxt = sender.encrypt(text, address, AD)
    return h, c, nxt


def he_recv(receiver, header, ciphertext, address):
    """Returns (plaintext, next_address). Raises on failure."""
    return receiver.decrypt(header, ciphertext, address, AD)


def junk_like(ciphertext):
    return os.urandom(len(ciphertext))


_STATE_FIELDS = ("DHs", "DHr", "RK", "CKs", "CKr", "Ns", "Nr", "PN",
                 "HKs", "HKr", "NHKs", "NHKr")


def state_of(r):
    """Observable ratchet state, read directly (works on the original code too)."""
    snap = {f: getattr(r, f) for f in _STATE_FIELDS}
    snap["MKSKIPPED"] = dict(r.MKSKIPPED)
    return snap


class _Base(unittest.TestCase):
    def assertStateEqual(self, before, after):
        self.assertEqual(before.keys(), after.keys())
        for k in before:
            self.assertEqual(before[k], after[k], f"state field {k} changed")


# ---------------------------------------------------------------- tests

class TestHeaderEncryptionTransactional(_Base):

    def test_genuine_exchange_both_directions(self):
        alice, bob = make_he_pair()
        A, B = os.urandom(32), os.urandom(32)   # PBB addresses per direction

        h, c, A1 = he_send(alice, A, b"hello bob")
        pt, A1r = he_recv(bob, h, c, A)
        self.assertEqual(pt, b"hello bob")
        self.assertEqual(A1, A1r)

        h, c, B1 = he_send(bob, B, b"hi alice")
        pt, B1r = he_recv(alice, h, c, B)
        self.assertEqual(pt, b"hi alice")
        self.assertEqual(B1, B1r)

    def test_forged_junk_with_genuine_header_is_rolled_back(self):
        """Attacker copies the header of m2 and attaches junk at m2's address.
        Bob must raise, roll back, and still accept the genuine m2 afterwards."""
        alice, bob = make_he_pair()
        A0 = os.urandom(32)

        h1, c1, A1 = he_send(alice, A0, b"m1")
        self.assertEqual(he_recv(bob, h1, c1, A0)[0], b"m1")

        h2, c2, A2 = he_send(alice, A1, b"m2 genuine")

        before = state_of(bob)
        with self.assertRaises(Exception):
            he_recv(bob, h2, junk_like(c2), A1)          # forged note first
        self.assertStateEqual(before, state_of(bob))      # rolled back exactly

        pt, A2r = he_recv(bob, h2, c2, A1)                # genuine note still works
        self.assertEqual(pt, b"m2 genuine")
        self.assertEqual(A2, A2r)

        # the conversation keeps working afterwards
        for i in range(3, 8):
            h, c, nxt = he_send(alice, A2, f"m{i}".encode())
            pt, A2 = he_recv(bob, h, c, A2)
            self.assertEqual(pt, f"m{i}".encode())
            self.assertEqual(nxt, A2)

    def test_junk_note_before_dh_ratchet_step_does_not_desync(self):
        """A forged note carrying the genuine header of a message that triggers
        a DH ratchet step (the dangerous path: it mutates RK/DHr/keys)."""
        alice, bob = make_he_pair()
        A0, B0 = os.urandom(32), os.urandom(32)

        h1, c1, A1 = he_send(alice, A0, b"alice 1")
        self.assertEqual(he_recv(bob, h1, c1, A0)[0], b"alice 1")

        # Bob replies: his next message starts a new sending chain.
        h, c, B1 = he_send(bob, B0, b"bob 1")
        self.assertEqual(he_recv(alice, h, c, B0)[0], b"bob 1")

        # Alice now ratchets; her next message carries a new DH key.
        h2, c2, A2 = he_send(alice, A1, b"alice 2 (after ratchet)")

        before = state_of(bob)
        with self.assertRaises(Exception):
            he_recv(bob, h2, junk_like(c2), A1)           # forged ratchet note
        self.assertStateEqual(before, state_of(bob))

        pt, _ = he_recv(bob, h2, c2, A1)
        self.assertEqual(pt, b"alice 2 (after ratchet)")

        # and back-and-forth keeps working
        h, c, B2 = he_send(bob, B1, b"bob 2")
        self.assertEqual(he_recv(alice, h, c, B1)[0], b"bob 2")
        h, c, _ = he_send(alice, A2, b"alice 3")
        self.assertEqual(he_recv(bob, h, c, A2)[0], b"alice 3")

    def test_failed_skipped_key_is_not_consumed(self):
        """Out-of-order delivery: m4 arrives first, so the key for m3 is stored
        in MKSKIPPED. A forged note with m3's header + junk must NOT consume that
        key; the genuine m3 must still decrypt via the skipped-key path."""
        alice, bob = make_he_pair()
        addrs = [os.urandom(32) for _ in range(5)]   # addr[i] = where m(i+1) sits

        h1, c1, a = he_send(alice, addrs[0], b"m1")
        he_recv(bob, h1, c1, addrs[0])
        h2, c2, a = he_send(alice, addrs[1], b"m2")
        he_recv(bob, h2, c2, addrs[1])

        h3, c3, a3 = he_send(alice, addrs[2], b"m3")
        h4, c4, a4 = he_send(alice, a3, b"m4")

        self.assertEqual(he_recv(bob, h4, c4, a3)[0], b"m4")   # stores key for m3
        self.assertEqual(len(bob.MKSKIPPED), 1)
        key_before = dict(bob.MKSKIPPED)

        with self.assertRaises(Exception):
            he_recv(bob, h3, junk_like(c3), addrs[2])          # forged m3
        self.assertEqual(dict(bob.MKSKIPPED), key_before)       # key kept

        self.assertEqual(he_recv(bob, h3, c3, addrs[2])[0], b"m3")
        self.assertEqual(len(bob.MKSKIPPED), 0)                 # consumed only now


class TestBasicModeSignature(_Base):
    """Basic mode: decrypt(header, ciphertext, address, AD) must accept the
    address argument and stay transactional."""

    def test_basic_roundtrip_and_forgery_rollback(self):
        alice, bob = make_basic_pair()
        A0 = os.urandom(32)

        h1, (c1, A1) = alice.encrypt(b"basic 1", A0, AD)
        self.assertEqual(bob.decrypt(h1, c1, A0, AD), b"basic 1")

        h2, (c2, A2) = alice.encrypt(b"basic 2", A1, AD)
        before = state_of(bob)
        with self.assertRaises(Exception):
            bob.decrypt(h2, junk_like(c2), A1, AD)
        self.assertStateEqual(before, state_of(bob))
        self.assertEqual(bob.decrypt(h2, c2, A1, AD), b"basic 2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
