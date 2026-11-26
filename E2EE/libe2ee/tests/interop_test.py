#!/usr/bin/env python3
"""
Interop test: libe2ee (C, via ctypes on build/libe2ee.dylib) <-> the Python
reference (E2EE/protocol/protocol.py, header_encryption=True, + Padmé).

  (a) C inviter (Bob)      <-> Python Alice (DoubleRatchet.init_alice)
  (b) Python Bob (init_bob) <-> C joiner (Alice)

At every step the PBB addresses are checked to be equal on both sides.
Run:  make interop   (creates .venv with `cryptography`)
"""
import ctypes
import os
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIBDIR = HERE.parent
E2EE_ROOT = LIBDIR.parent
sys.path.insert(0, str(E2EE_ROOT / "protocol"))

from cryptography.hazmat.primitives import hashes, serialization                 # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import (                   # noqa: E402
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF                         # noqa: E402
from protocol import DoubleRatchet                                               # noqa: E402

# ---------------------------------------------------------------------------
# Padmé — copied verbatim from E2EE/fingerprinting/fingerprint.py (that module
# imports curl_cffi at import time, which this test does not need).
# ---------------------------------------------------------------------------
_LENGTH_PREFIX = 4
_MIN_PADDED_SIZE = 64


def _padme_size(length: int) -> int:
    if length < 2:
        return length
    E = length.bit_length() - 1
    S = E.bit_length()
    last_bits = E - S
    if last_bits <= 0:
        return length
    mask = (1 << last_bits) - 1
    return (length + mask) & ~mask


def _pad(data: bytes) -> bytes:
    prefixed = len(data).to_bytes(_LENGTH_PREFIX, "big") + data
    target = max(_padme_size(len(prefixed)), _MIN_PADDED_SIZE)
    return prefixed + b"\x00" * (target - len(prefixed))


def _unpad(padded: bytes) -> bytes:
    if len(padded) < _LENGTH_PREFIX:
        raise ValueError("padded blob too short for length prefix")
    length = int.from_bytes(padded[:_LENGTH_PREFIX], "big")
    end = _LENGTH_PREFIX + length
    if end > len(padded):
        raise ValueError("declared length exceeds padded blob")
    return padded[_LENGTH_PREFIX:end]


# ---------------------------------------------------------------------------
# Bootstrap addresses exactly as E2EE/protocol/main.py
# ---------------------------------------------------------------------------
def _hkdf(ikm, info, salt=None):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def py_addresses(SK):
    k_addr = _hkdf(SK, b"PBB Protocol Address Key")
    return (_hkdf(k_addr, b"PBB Protocol Address A to B"),
            _hkdf(k_addr, b"PBB Protocol Address B to A"))


# ---------------------------------------------------------------------------
# ctypes binding
# ---------------------------------------------------------------------------
lib = ctypes.CDLL(str(LIBDIR / "build" / "libe2ee.dylib"))
u8p = ctypes.POINTER(ctypes.c_uint8)
sess_p = ctypes.c_void_p
lib.e2ee_invite_create.argtypes = [ctypes.c_char_p, ctypes.POINTER(sess_p)]
lib.e2ee_invite_accept.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(sess_p)]
lib.e2ee_session_free.argtypes = [sess_p]
lib.e2ee_session_free.restype = None
lib.e2ee_session_is_initiator.argtypes = [sess_p]
lib.e2ee_session_can_send.argtypes = [sess_p]
lib.e2ee_session_send_address.argtypes = [sess_p, ctypes.c_char_p]
lib.e2ee_session_recv_address.argtypes = [sess_p, ctypes.c_char_p]
lib.e2ee_encrypt.argtypes = [sess_p, ctypes.c_char_p, ctypes.c_size_t,
                             ctypes.POINTER(u8p), ctypes.POINTER(ctypes.c_size_t),
                             ctypes.POINTER(u8p), ctypes.POINTER(ctypes.c_size_t),
                             ctypes.c_char_p, ctypes.c_char_p]
lib.e2ee_commit_send.argtypes = [sess_p, ctypes.c_char_p]
lib.e2ee_decrypt.argtypes = [sess_p, ctypes.c_char_p, ctypes.c_size_t,
                             ctypes.c_char_p, ctypes.c_size_t,
                             ctypes.POINTER(u8p), ctypes.POINTER(ctypes.c_size_t)]
lib.e2ee_session_serialize.argtypes = [sess_p, ctypes.POINTER(u8p), ctypes.POINTER(ctypes.c_size_t)]
lib.e2ee_session_deserialize.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(sess_p)]
lib.e2ee_buffer_free.argtypes = [u8p, ctypes.c_size_t]
lib.e2ee_buffer_free.restype = None
lib.e2ee_strerror.argtypes = [ctypes.c_int]
lib.e2ee_strerror.restype = ctypes.c_char_p

E2EE_OK, E2EE_ERR_AUTH = 0, -2


class CError(Exception):
    def __init__(self, rc):
        super().__init__(f"{rc} ({lib.e2ee_strerror(rc).decode()})")
        self.rc = rc


def _take(ptr, n):
    data = ctypes.string_at(ptr, n)
    lib.e2ee_buffer_free(ptr, n)
    return data


class CSession:
    def __init__(self, handle):
        self.h = handle

    @classmethod
    def invite_create(cls):
        inv = ctypes.create_string_buffer(129)
        h = sess_p()
        rc = lib.e2ee_invite_create(inv, ctypes.byref(h))
        if rc:
            raise CError(rc)
        return inv.raw, cls(h)

    @classmethod
    def invite_accept(cls, invite):
        h = sess_p()
        rc = lib.e2ee_invite_accept(invite, len(invite), ctypes.byref(h))
        if rc:
            raise CError(rc)
        return cls(h)

    def send_address(self):
        b = ctypes.create_string_buffer(32)
        assert lib.e2ee_session_send_address(self.h, b) == E2EE_OK
        return b.raw

    def recv_address(self):
        b = ctypes.create_string_buffer(32)
        assert lib.e2ee_session_recv_address(self.h, b) == E2EE_OK
        return b.raw

    def encrypt(self, pt):
        hp, cp = u8p(), u8p()
        hl, cl = ctypes.c_size_t(), ctypes.c_size_t()
        used, nxt = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
        rc = lib.e2ee_encrypt(self.h, pt, len(pt), ctypes.byref(hp), ctypes.byref(hl),
                              ctypes.byref(cp), ctypes.byref(cl), used, nxt)
        if rc:
            raise CError(rc)
        return _take(hp, hl.value), _take(cp, cl.value), used.raw, nxt.raw

    def commit_send(self, nxt):
        assert lib.e2ee_commit_send(self.h, nxt) == E2EE_OK

    def decrypt(self, header, ct):
        pp, pl = u8p(), ctypes.c_size_t()
        rc = lib.e2ee_decrypt(self.h, header, len(header), ct, len(ct),
                              ctypes.byref(pp), ctypes.byref(pl))
        if rc:
            raise CError(rc)
        return _take(pp, pl.value)

    def serialize(self):
        p, n = u8p(), ctypes.c_size_t()
        rc = lib.e2ee_session_serialize(self.h, ctypes.byref(p), ctypes.byref(n))
        if rc:
            raise CError(rc)
        return _take(p, n.value)

    def reload(self):
        """Serialize, free and deserialize (simulates app restart)."""
        blob = self.serialize()
        h = sess_p()
        rc = lib.e2ee_session_deserialize(blob, len(blob), ctypes.byref(h))
        if rc:
            raise CError(rc)
        lib.e2ee_session_free(self.h)
        self.h = h

    def free(self):
        lib.e2ee_session_free(self.h)
        self.h = None


class PyPeer:
    """Python reference peer: ratchet from protocol.py + middleware-style addresses."""

    def __init__(self, ratchet, send_addr, recv_addr):
        self.r, self.send, self.recv = ratchet, send_addr, recv_addr

    def encrypt(self, pt):
        used = self.send
        h, c, nxt = self.r.encrypt(_pad(pt), used)
        return h, c, used, nxt

    def commit_send(self, nxt):
        self.send = nxt

    def decrypt(self, h, c):
        padded, nxt = self.r.decrypt(h, c, self.recv)
        self.recv = nxt
        return _unpad(padded)


# ---------------------------------------------------------------------------
STATS = {"py->c": 0, "c->py": 0, "checks": 0}


def check(cond, msg):
    STATS["checks"] += 1
    if not cond:
        raise AssertionError(msg)


def deliver(sender, receiver, pt, direction):
    """sender.encrypt -> commit -> receiver.decrypt, with address checks."""
    recv_before = receiver.recv_address() if isinstance(receiver, CSession) else receiver.recv
    h, c, used, nxt = sender.encrypt(pt)
    check(used == recv_before, f"{direction}: write address != reader's address")
    sender.commit_send(nxt)
    got = receiver.decrypt(h, c)
    check(got == pt, f"{direction}: plaintext mismatch")
    recv_after = receiver.recv_address() if isinstance(receiver, CSession) else receiver.recv
    send_after = sender.send_address() if isinstance(sender, CSession) else sender.send
    check(recv_after == nxt == send_after, f"{direction}: next address mismatch")
    STATS[direction] += 1


def random_message(rng, i):
    kind = i % 7
    if kind == 0:
        return b""
    if kind == 1:
        return f"missatge {i} — àèéíòóú ñ 🔐".encode()
    if kind == 2:
        return os.urandom(rng.randint(1, 5000))
    return f"msg {i} ".encode() * rng.randint(1, 40)


def conversation(c_side, py_side, c_is_alice, rng, rounds=60):
    """Alice speaks first (the app's automatic hello), then random alternation/bursts."""
    alice, bob = (c_side, py_side) if c_is_alice else (py_side, c_side)
    a2b = "c->py" if c_is_alice else "py->c"
    b2a = "py->c" if c_is_alice else "c->py"
    deliver(alice, bob, b"hello", a2b)
    i = 0
    for r in range(rounds):
        for _ in range(rng.randint(1, 4)):
            i += 1
            deliver(bob, alice, random_message(rng, i), b2a)
        for _ in range(rng.randint(0, 4)):
            i += 1
            deliver(alice, bob, random_message(rng, i), a2b)
        if r % 15 == 7:
            c_side.reload()          # persistence round-trip mid-conversation

    # Tamper with a Python-produced message: C must reject it and keep its state.
    sender, receiver = (py_side, c_side)
    h, c, used, nxt = sender.encrypt(b"genuine after tamper")
    sender.commit_send(nxt)
    before = c_side.serialize()
    bad = bytearray(c)
    bad[5] ^= 1
    try:
        receiver.decrypt(h, bytes(bad))
        check(False, "tampered message accepted")
    except CError as e:
        check(e.rc == E2EE_ERR_AUTH, f"tamper: unexpected error {e}")
    check(c_side.serialize() == before, "state changed after failed decrypt")
    check(receiver.decrypt(h, c) == b"genuine after tamper", "genuine after tamper failed")
    check(receiver.recv_address() == nxt, "address after tamper/genuine")

    # Out-of-order on one chain (plaintext only: see README on address chains).
    s, rcv = (c_side, py_side)
    h1, c1, _, n1 = s.encrypt(b"first")
    s.commit_send(n1)
    h2, c2, _, n2 = s.encrypt(b"second")
    s.commit_send(n2)
    check(rcv.decrypt(h2, c2) == b"second", "ooo second")
    check(rcv.decrypt(h1, c1) == b"first", "ooo first (skipped key)")


def scenario_a(rng):
    """C inviter (Bob) <-> Python Alice."""
    invite, c_bob = CSession.invite_create()
    check(len(invite) == 129 and invite[0] == 1, "invite format")
    SK, HKa, NHKb, bob_pub = invite[1:33], invite[33:65], invite[65:97], invite[97:129]
    a2b, b2a = py_addresses(SK)
    check(c_bob.send_address() == b2a and c_bob.recv_address() == a2b, "(a) bootstrap addresses")
    check(lib.e2ee_session_is_initiator(c_bob.h) == 0, "(a) role")
    check(lib.e2ee_session_can_send(c_bob.h) == 0, "(a) Bob cannot send before first receive")
    py_alice = PyPeer(DoubleRatchet.init_alice(SK, X25519PublicKey.from_public_bytes(bob_pub),
                                               HKa, NHKb, header_encryption=True), a2b, b2a)
    conversation(c_bob, py_alice, c_is_alice=False, rng=rng)
    c_bob.free()


def scenario_b(rng):
    """Python Bob (inviter) <-> C joiner (Alice)."""
    SK, HKa, NHKb = os.urandom(32), os.urandom(32), os.urandom(32)
    bob_priv = X25519PrivateKey.generate()
    bob_pub = bob_priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                 serialization.PublicFormat.Raw)
    invite = b"\x01" + SK + HKa + NHKb + bob_pub
    a2b, b2a = py_addresses(SK)
    py_bob = PyPeer(DoubleRatchet.init_bob(SK, bob_priv, HKa, NHKb, header_encryption=True), b2a, a2b)
    c_alice = CSession.invite_accept(invite)
    check(c_alice.send_address() == a2b and c_alice.recv_address() == b2a, "(b) bootstrap addresses")
    check(lib.e2ee_session_is_initiator(c_alice.h) == 1, "(b) role")
    conversation(c_alice, py_bob, c_is_alice=True, rng=rng)
    c_alice.free()


def main():
    rng = random.Random(1234)
    for _ in range(3):
        scenario_a(rng)
        scenario_b(rng)
    print(f"interop OK: {STATS['py->c']} Python->C and {STATS['c->py']} C->Python messages, "
          f"{STATS['checks']} checks")


if __name__ == "__main__":
    main()
