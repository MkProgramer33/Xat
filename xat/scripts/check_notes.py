"""Checks a `/getnotesjson` dump from the end-to-end test: only ciphertext, at changing addresses.

    python3 check_notes.py <dump.json> <expected number of notes>
"""
import base64
import json
import sys

# Words from the test messages, the nicknames and the plaintext payload format.
PLAINTEXT_MARKERS = [b"secret", b"hola", b"Bruno", b"Alice", b'"type"', b'"text"', b"hello"]

with open(sys.argv[1], "rb") as handle:
    raw = handle.read()
notes = json.loads(raw)["notes"]
expected = int(sys.argv[2])

blobs = [raw]
for note in notes.values():
    content = json.loads(note["content"])
    assert sorted(content) == ["ciphertext", "header"], content
    header = base64.b64decode(content["header"], validate=True)
    ciphertext = base64.b64decode(content["ciphertext"], validate=True)
    assert len(header) == 96, len(header)
    assert len(ciphertext) >= 112 and (len(ciphertext) - 32) % 16 == 0, len(ciphertext)
    blobs += [header, ciphertext]

leaks = sorted({marker.decode() for marker in PLAINTEXT_MARKERS for blob in blobs if marker in blob})
addresses = [note["pubkey"] for note in notes.values()]

for note in sorted(notes.values(), key=lambda n: n["timestamp"]):
    content = json.loads(note["content"])
    print(f'  to={note["pubkey"][:24]}…  header={content["header"][:16]}…  '
          f'ct={len(base64.b64decode(content["ciphertext"]))} B')
print(f"notes: {len(notes)}  distinct addresses: {len(set(addresses))}  plaintext markers found: {leaks or 'none'}")

assert not leaks, leaks
assert len(notes) == expected, f"expected {expected} notes"
assert len(set(addresses)) == len(addresses) and all(len(a) == 64 for a in addresses), "addresses must change"
print("OK")
