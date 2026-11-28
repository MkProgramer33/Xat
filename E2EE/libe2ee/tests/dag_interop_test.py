#!/usr/bin/env python3
"""
DAG interop test: libe2ee DAG core (C, via ctypes on build/libe2ee.dylib) <-> the Python
node's DAG (E2EE/dag/note.py + dag.py, imported by path).

  (a) Python NoteDAG mines notes with tricky content -> Note.to_dict JSON (both the
      ensure_ascii=True wire form that jsonpickle/jsonify emit and a raw-UTF-8 form)
      -> C accepts every note with the identical hash, one by one and in bulk
      ({"notes":{hash:note}} as served by /getnotesjson).
  (b) C mines notes (add_local) -> Python Note.from_dict(...).compute_hash() equals the
      C hash and meets Python's _meets_target; Python NoteDAG accepts them as children.
  (c) C notes_json / get_notes_json / serialize parse in Python into the same dict that
      Python builds from its own notes ({h: n.to_dict()}).

Run:  make dag-interop   (prefers E2EE/.venv; jsonpickle/curl_cffi are stubbed if absent)
"""
import ctypes
import importlib.util
import json
import random
import sys
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIBDIR = HERE.parent
E2EE_ROOT = LIBDIR.parent
DAG_DIR = E2EE_ROOT / "dag"
DIFFICULTY = 3

# --- import E2EE/dag/note.py and dag.py by path ------------------------------------
# dag.py imports jsonpickle and fingerprinting.fingerprint (curl_cffi) for its P2P parts,
# which this test never exercises; stub them only if the real ones are not importable.
sys.path.insert(0, str(E2EE_ROOT))
try:
    import jsonpickle  # noqa: F401
except ImportError:
    sys.modules["jsonpickle"] = types.ModuleType("jsonpickle")
try:
    from fingerprinting.fingerprint import Fingerprint  # noqa: F401
except ImportError:
    pkg = types.ModuleType("fingerprinting")
    fp = types.ModuleType("fingerprinting.fingerprint")
    fp.Fingerprint = type("Fingerprint", (), {})
    pkg.fingerprint = fp
    sys.modules["fingerprinting"] = pkg
    sys.modules["fingerprinting.fingerprint"] = fp


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod            # dag.py does `from note import Note`
    spec.loader.exec_module(mod)
    return mod


note_mod = load("note", DAG_DIR / "note.py")
dag_mod = load("dag", DAG_DIR / "dag.py")
Note, NoteDAG = note_mod.Note, dag_mod.NoteDAG

# --- ctypes binding ---------------------------------------------------------------
lib = ctypes.CDLL(str(LIBDIR / "build" / "libe2ee.dylib"))
P, c_char_pp = ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
lib.e2ee_dag_create.argtypes = [ctypes.c_uint, ctypes.POINTER(P)]
lib.e2ee_dag_free.argtypes = [P]
lib.e2ee_dag_add_local.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int64, c_char_pp, ctypes.c_char_p]
lib.e2ee_dag_insert_json.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p]
lib.e2ee_dag_insert_many_json.argtypes = [P, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
lib.e2ee_dag_has.argtypes = [P, ctypes.c_char_p]
lib.e2ee_dag_count.argtypes = [P]
lib.e2ee_dag_count.restype = ctypes.c_size_t
lib.e2ee_dag_tip_count.argtypes = [P]
lib.e2ee_dag_tip_count.restype = ctypes.c_size_t
for fn in ("e2ee_dag_inventory_json", "e2ee_dag_missing_parents_json", "e2ee_dag_serialize"):
    getattr(lib, fn).argtypes = [P, c_char_pp]
lib.e2ee_dag_notes_json.argtypes = [P, ctypes.c_char_p, c_char_pp]
lib.e2ee_dag_get_notes_json.argtypes = [P, ctypes.c_char_p, c_char_pp]
lib.e2ee_dag_deserialize.argtypes = [ctypes.c_char_p, ctypes.c_uint, ctypes.POINTER(P)]
lib.e2ee_string_free.argtypes = [P]
lib.e2ee_strerror.argtypes = [ctypes.c_int]
lib.e2ee_strerror.restype = ctypes.c_char_p


def ok(rc, what):
    if rc != 0:
        raise AssertionError(f"{what}: rc={rc} ({lib.e2ee_strerror(rc).decode()})")


def take(fn, *args):
    out = P()
    ok(fn(*args, ctypes.byref(out)), fn.__name__)
    try:
        return ctypes.string_at(out.value).decode("utf-8")
    finally:
        lib.e2ee_string_free(out)


class CDag:
    def __init__(self, difficulty=DIFFICULTY, handle=None):
        self.h = handle or P()
        if handle is None:
            ok(lib.e2ee_dag_create(difficulty, ctypes.byref(self.h)), "create")

    def __del__(self):
        lib.e2ee_dag_free(self.h)

    def insert(self, js: str):
        hb = ctypes.create_string_buffer(65)
        rc = lib.e2ee_dag_insert_json(self.h, js.encode("utf-8"), hb)
        return rc, hb.value.decode()

    def insert_many(self, js: str):
        rej = ctypes.c_int(-1)
        n = lib.e2ee_dag_insert_many_json(self.h, js.encode("utf-8"), ctypes.byref(rej))
        return n, rej.value

    def add_local(self, content: str, pubkey, ts: int):
        out, hb = P(), ctypes.create_string_buffer(65)
        ok(lib.e2ee_dag_add_local(self.h, content.encode("utf-8"),
                                  pubkey.encode() if pubkey else None, ts, ctypes.byref(out), hb), "add_local")
        js = ctypes.string_at(out.value).decode("utf-8")
        lib.e2ee_string_free(out)
        return js, hb.value.decode()

    def notes_json(self, to=None):
        return take(lib.e2ee_dag_notes_json, self.h, to.encode() if to else None)

    def count(self):
        return lib.e2ee_dag_count(self.h)

    def tips(self):
        return lib.e2ee_dag_tip_count(self.h)


# --- tricky content -----------------------------------------------------------------
def real_c_payload(rng):
    """Same construction as middleware._serialize_payload (base64 ciphertext/header)."""
    import base64
    hdr = base64.b64encode(rng.randbytes(96)).decode("ascii")
    ct = base64.b64encode(rng.randbytes(rng.randrange(64, 600))).decode("ascii")
    return json.dumps({"ciphertext": ct, "header": hdr}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def tricky_contents(rng):
    base = [
        "hola",
        "",
        'quotes " and \\ backslashes \\" \\\\',
        "newlines\n\r\n tabs\t bs\b ff\f",
        "controls \x00\x01\x07\x0b\x1f del \x7f slash / ",
        "unicode é ñ ü € 中文 العربية 😀🔐    ﻿ ￿",
        "json-in-json " + json.dumps({"a": "b\"c", "n": [1, 2, {"x": "\\"}]}),
        json.dumps(json.dumps({"nested": "twice \"quoted\""})),
        real_c_payload(rng),
        real_c_payload(rng),
        "x" * 5000,
        "😀" * 1000,
    ]
    for _ in range(8):  # random BMP + astral code points, excluding surrogates
        cps = [rng.choice([rng.randrange(0, 0x80), rng.randrange(0x80, 0xD800),
                           rng.randrange(0xE000, 0x10000), rng.randrange(0x10000, 0x110000)])
               for _ in range(rng.randrange(1, 80))]
        base.append("".join(map(chr, cps)))
    return base


def pubkey(rng):
    return rng.choice([None, rng.randbytes(32).hex()])


# --- (a) Python mines -> C accepts with the same hash --------------------------------
def test_python_to_c(rng):
    pdag = NoteDAG(difficulty=DIFFICULTY, rng=random.Random(1))
    contents = tricky_contents(rng)
    for i, c in enumerate(contents):
        # occasionally a "concurrent" batch on a stale snapshot, to grow multiple tips
        if i % 5 == 3:
            snap = pdag.get_tips()
            for j in range(3):
                pdag.add_note(f"{c} #{j}", pubkey=pubkey(rng), parents=pdag.select_parents(tips=snap))
        else:
            pdag.add_note(c, pubkey=pubkey(rng))

    cdag = CDag()
    for h, n in pdag.notes.items():
        d = n.to_dict()
        for wire in (json.dumps(d), json.dumps(d, ensure_ascii=False, indent=1)):
            rc, ch = cdag.insert(wire)
            ok(rc, f"C insert of Python note {h[:12]}")
            assert ch == h, f"hash mismatch {ch} != {h} for {d!r}"
    assert cdag.count() == len(pdag.notes), (cdag.count(), len(pdag.notes))
    assert cdag.tips() == pdag.tip_count(), (cdag.tips(), pdag.tip_count())

    # bulk, in the exact /getnotesjson shape (main.py: jsonpickle.encode({"notes": ...}, unpicklable=False))
    served = {"notes": {h: n.to_dict() for h, n in pdag.notes.items()}}
    try:
        import warnings
        import jsonpickle as jp
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            wire = jp.encode(served, unpicklable=False)
    except (ImportError, AttributeError):
        wire = json.dumps(served)
    fresh = CDag()
    n, rej = fresh.insert_many(wire)
    assert (n, rej) == (len(pdag.notes), 0), (n, rej)
    assert fresh.insert_many(wire) == (0, 0)

    # Python tamper -> C rejects (dag.tamper rewrites content without re-mining)
    victim = next(iter(pdag.notes))
    pdag.tamper(victim, pdag.notes[victim].content + "!")
    tampered = pdag.notes[victim].to_dict()
    rc, _ = CDag().insert(json.dumps(tampered))
    if Note.from_dict(tampered).compute_hash().startswith("0" * DIFFICULTY):
        assert rc == 0     # astronomically unlikely: a different, valid note
    else:
        assert rc == -2, rc   # E2EE_ERR_AUTH
    # filed under the old hash it is rejected even if PoW happened to pass
    n, rej = CDag().insert_many(json.dumps({"notes": {victim: tampered}}))
    assert (n, rej) == (0, 1), (n, rej)
    print(f"  (a) {len(pdag.notes)} Python-mined notes accepted by C with identical hashes "
          f"(single + bulk /getnotesjson), tips {pdag.tip_count()}, tamper rejected")
    return pdag


# --- (b) C mines -> Python computes the same hash -----------------------------------
def test_c_to_python(rng):
    cdag = CDag()
    pdag = NoteDAG(difficulty=DIFFICULTY)
    contents = tricky_contents(rng)
    ts0 = int(time.time())
    for i, c in enumerate(contents):
        js, h = cdag.add_local(c.replace("\x00", "\x01"), pubkey(rng), ts0 + i)  # C API takes NUL-terminated strings
        d = json.loads(js)
        assert list(d) == ["content", "parents", "nonce", "timestamp", "pubkey"], list(d)
        n = Note.from_dict(d)
        ph = n.compute_hash()
        assert ph == h, f"hash mismatch C {h} != Python {ph} for {d!r}"
        assert pdag._meets_target(ph), ph
        assert n.to_dict() == d
        # Python accepts it into its own DAG under the same hash (parents already present)
        assert all(p in pdag.notes for p in n.parents)
        pdag.notes[ph] = n
        pdag.child_count[ph] = 0
        for p in n.parents:
            pdag.child_count[p] = pdag.child_count.get(p, 0) + 1
    assert pdag.verify_integrity() == []
    assert cdag.tips() == pdag.tip_count()
    print(f"  (b) {len(contents)} C-mined notes: Python compute_hash() matches, _meets_target ok, "
          f"verify_integrity clean")
    return cdag, pdag


# --- (c) C listings parse into the same dict as Python's -----------------------------
def test_listings(pdag_a, cdag_b, pdag_b):
    # rebuild a C DAG from Python (a) and compare full listing + filtered listing
    cdag = CDag()
    for n in pdag_a.notes.values():
        cdag.insert(json.dumps(n.to_dict()))
    # pdag_a had one note tampered at the end of (a): compare against the untampered ones
    expected = {h: n.to_dict() for h, n in pdag_a.notes.items() if n.compute_hash() == h}
    got = json.loads(cdag.notes_json())
    assert got == {"notes": expected}, "notes_json differs from Python /getnotesjson dict"

    expected_b = {"notes": {h: n.to_dict() for h, n in pdag_b.notes.items()}}
    raw = cdag_b.notes_json()
    assert json.loads(raw) == expected_b
    # and byte-identical to a compact json.dumps(ensure_ascii=False) of the same dict
    assert raw == json.dumps(expected_b, ensure_ascii=False, separators=(",", ":")), "C output not byte-equal"

    to = next(n.pubkey for n in pdag_b.notes.values() if n.pubkey)
    want = {"notes": {h: n.to_dict() for h, n in pdag_b.notes.items() if n.pubkey == to}}   # main.py filter
    assert json.loads(cdag_b.notes_json(to)) == want

    some = list(pdag_b.notes)[::3]
    req = json.dumps({"hashes": some + ["0" * 64]})
    got = json.loads(take(lib.e2ee_dag_get_notes_json, cdag_b.h, req.encode()))
    assert got == {"notes": {h: pdag_b.notes[h].to_dict() for h in some}}

    inv = json.loads(take(lib.e2ee_dag_inventory_json, cdag_b.h))
    assert inv == {"hashes": list(pdag_b.notes)}
    assert json.loads(take(lib.e2ee_dag_missing_parents_json, cdag_b.h)) == {"hashes": []}

    # persistence: C serialize -> C deserialize; and Python NoteDAG.to_json() -> C deserialize
    ser = take(lib.e2ee_dag_serialize, cdag_b.h)
    h2 = P()
    ok(lib.e2ee_dag_deserialize(ser.encode(), DIFFICULTY, ctypes.byref(h2)), "deserialize")
    restored = CDag(handle=h2)
    assert json.loads(restored.notes_json()) == expected_b
    h3 = P()
    ok(lib.e2ee_dag_deserialize(pdag_b.to_json().encode(), DIFFICULTY, ctypes.byref(h3)), "deserialize py to_json")
    from_py = CDag(handle=h3)
    assert json.loads(from_py.notes_json()) == expected_b
    # Python can load the C notes_json as its own to_json format
    back = NoteDAG.from_json(json.dumps({"difficulty": DIFFICULTY, **json.loads(raw)}))
    assert back.verify_integrity() == [] and set(back.notes) == set(pdag_b.notes)
    print("  (c) notes_json / filtered / get_notes / inventory / serialize parse into the same "
          "dicts as Python (and are byte-equal to compact json.dumps(ensure_ascii=False))")


def main():
    rng = random.Random(20261128)
    print("libe2ee DAG interop (C <-> E2EE/dag Python)")
    pdag_a = test_python_to_c(rng)
    cdag_b, pdag_b = test_c_to_python(rng)
    test_listings(pdag_a, cdag_b, pdag_b)
    print("DAG INTEROP OK")


if __name__ == "__main__":
    main()
