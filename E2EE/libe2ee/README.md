# libe2ee

A C port of the TFG Python E2EE client crypto. It contains the Double Ratchet
(Signal spec rev. 4, **header-encryption variant**), the PBB (Public Bulletin Board)
address chain and Padmé padding. It is **byte-compatible** with:

| Python reference | What it covers |
|---|---|
| `E2EE/protocol/protocol.py` | `DoubleRatchet` with `header_encryption=True`, KDFs, header/message AEAD, `derive_next_address` |
| `E2EE/protocol/main.py` | bootstrap: `K_addr`, A→B / B→A addresses |
| `E2EE/fingerprinting/fingerprint.py` | Padmé `_pad` / `_unpad` |
| `E2EE/middleware/middleware.py` | order of operations: pad → encrypt; commit the send address only after the POST succeeds |
| `E2EE/dag/note.py`, `E2EE/dag/dag.py` | the PBB DAG: note canonical bytes + hash, proof of work, k=2 tip selection (see [DAG](#dag-bulletin-board-core-e2ee_dagh)) |

`tests/interop_test.py` and `tests/dag_interop_test.py` check the compatibility in both
directions against the Python code.

> **Not audited.** This is a student/research implementation. Do not rely on it for
> high-risk use without an independent review.

## Layout

```
include/e2ee.h            public API: ratchet sessions
include/e2ee_dag.h        public API: DAG bulletin board (peer-side copy, mining, validation)
src/primitives.c          CommonCrypto SHA-256 / HMAC / AES-256-CBC, HKDF (RFC 5869),
                          SecRandomCopyBytes, Monocypher X25519, wipe / constant-time compare
src/ratchet.c             Double Ratchet (HE), skipped keys, next-address derivation
src/padme.c               Padmé padding
src/session.c             invites, addresses, encrypt / transactional decrypt, strerror
src/serialize.c           versioned state serialization
src/dag.c                 DAG core: notes, canonical hash, PoW, tips, sync/persistence JSON
src/json.c, e2ee_json.h   strict minimal JSON parser + Python-compatible writer (internal)
src/e2ee_internal.h       internal declarations (not part of the API)
third_party/monocypher/   Monocypher 4.0.2, official release, unmodified (+ LICENCE.md)
tests/test_e2ee.c         C unit tests (ratchet)
tests/test_dag.c          C unit tests (DAG)
tests/interop_test.py     Python <-> C ratchet interop (ctypes on build/libe2ee.dylib)
tests/dag_interop_test.py Python <-> C DAG interop (imports E2EE/dag/*.py by path)
tests/swift/              XCTest smoke tests (`import E2EECore`, ratchet + DAG)
Makefile, Package.swift, build_xcframework.sh
```

The Monocypher tarball came from https://monocypher.org/download/. Its SHA-512 was
checked against the published `.sha512`. Its sources match the GitHub tag `4.0.2`
except for the version-string comment.
Monocypher is used **only** for X25519 (`crypto_x25519`, `crypto_x25519_public_key`)
and `crypto_wipe`.

## Build and test (macOS)

```sh
make                 # build/libe2ee.a + build/libe2ee.dylib  (-Wall -Wextra -Werror -std=c11 -O2)
make test            # C unit tests (test_e2ee + test_dag)
make test-asan       # same tests under AddressSanitizer + UBSan
make test-leaks      # leaks(1) check (LeakSanitizer is unsupported on macOS)
make interop         # creates .venv (pip install cryptography) and runs tests/interop_test.py
make dag-interop     # tests/dag_interop_test.py with E2EE/.venv (falls back to python3 + stubs)
swift build && swift test               # SwiftPM C target "E2EECore" + XCTest smoke test
xcodebuild -scheme E2EECore -destination 'generic/platform=iOS Simulator' build
./build_xcframework.sh                  # build/E2EE.xcframework (ios-arm64, ios sim arm64+x86_64, macOS arm64+x86_64)
```

The dylib exports only the `e2ee_*` API (`-fvisibility=hidden`). The static
library, SwiftPM target and XCFramework also contain internal `e2ee_*` / `dr_*`
symbols and Monocypher's `crypto_*` symbols. If the app links another Monocypher
copy, use Monocypher's `change-prefix.sh` to avoid duplicate symbols.

### Using it from the iOS app

Add `E2EE/libe2ee` to the Xcode project as a local package, link the `E2EECore`
product, and `import E2EECore` in Swift. All functions return an `e2ee_result`
code (`E2EE_OK == 0`). Release the buffers that `e2ee_encrypt`, `e2ee_decrypt` and
`e2ee_session_serialize` return with `e2ee_buffer_free(buf, len)`. That call
wipes the buffer before freeing it. Release the DAG's JSON strings with
`e2ee_string_free`. After pulling the change that added `e2ee_dag.h`, SwiftPM or Xcode
may still be using a cached `E2EECore` module and report "cannot find 'e2ee_dag_…'".
Run `swift package clean` or *Product › Clean Build Folder* to fix it.

## API semantics

* **Roles.** The inviter is Bob (`e2ee_invite_create`, Python `init_bob`). It sends on B→A and receives on A→B.
  The joiner is Alice (`e2ee_invite_accept`, `init_alice`). It sends on A→B and receives on B→A.
  Bob has no sending chain until he has received a message, so `e2ee_session_can_send` is 0 and
  `e2ee_encrypt` returns `E2EE_ERR_STATE`. The app should make the joiner send an automatic
  first "hello".
* **Sending.** `e2ee_encrypt` pads the plaintext, encrypts it at the *current* send address and advances the ratchet.
  It returns `address_used` (where to POST the note) and `next_address`. Call
  `e2ee_commit_send(s, next_address)` only after the POST succeeds, as `middleware.post` does.
  If the POST fails and the app does not commit, the next message is written to the same address.
  That message still decrypts, because its header carries a higher `n` and the
  receiver keeps the skipped key. The app is responsible for retrying.
* **Receiving.** `e2ee_decrypt` decrypts a note read at the *current* receive address,
  unpads it and moves the receive address on.
  It is **transactional**: every ratchet change happens on a deep copy of the state and is committed only on success.
  Any failure leaves the session byte-for-byte unchanged: bad header or MAC, malformed lengths,
  MAX_SKIP exceeded, bad Padmé framing, out of memory.
  The C tests compare serialized state before and after a failure to check this.
* **Persistence.** `e2ee_session_serialize` / `e2ee_session_deserialize` save and restore the full state,
  including skipped keys (format below).
  The serialized blob contains **every secret**: store it only in the Keychain or encrypted.
* **Thread safety.** None. Serialize all calls on one session (the Python middleware uses a lock).

Error codes: `ARG` bad argument; `AUTH` the header could not be decrypted under any known
header key, or a MAC/padding check failed; `NOMEM`; `STATE` wrong state, e.g. Bob before his first receive;
`SKIP` more than `MAX_SKIP` = 1000 skipped messages in one chain; `FORMAT` malformed input,
invite, serialized blob or Padmé framing; `RNG` `SecRandomCopyBytes` failed; `CRYPTO` a primitive
failed, including an all-zero X25519 output (low-order public key). The Python `cryptography`
library also rejects that last case.

## Wire formats (identical to Python)

All integers are big-endian.

**Invite** (`E2EE_INVITE_LEN` = 129 bytes, sent out of band, e.g. as a QR code):
`0x01 || SK(32) || HKa(32) || NHKb(32) || bob_pub(32)`

**Bootstrap addresses** (`main.py`; `salt=None` means 32 zero bytes):
```
K_addr = HKDF(ikm=SK,     salt=None, info="PBB Protocol Address Key",    L=32)
A->B   = HKDF(ikm=K_addr, salt=None, info="PBB Protocol Address A to B", L=32)
B->A   = HKDF(ikm=K_addr, salt=None, info="PBB Protocol Address B to A", L=32)
```

**KDFs**
```
KDF_RK_HE(rk, dh)  = HKDF(ikm=dh, salt=rk, info="DoubleRatchetHE_RootKDF", L=96) -> RK | CK | NHK
KDF_CK(ck)         = (HMAC(ck, 0x02) -> next CK, HMAC(ck, 0x01) -> MK)
msg keys(mk)       = HKDF(ikm=mk, salt=0^32, info="DoubleRatchet_MsgKeys", L=80) -> enc(32) | auth(32) | iv(16)
header keys(hk)    = HKDF(ikm=hk, salt=0^32, info="DoubleRatchetHE_HeaderKeys", L=64) -> enc(32) | auth(32)
next_address       = HKDF(ikm=mk, salt=address, info="PBB Protocol Next Address", L=32)
```
`init_alice`: `DHs` is fresh, `DHr = bob_pub`, `RK, CKs, NHKs = KDF_RK_HE(SK, DH(DHs, DHr))`, `HKs = HKa`, `NHKr = NHKb`.
`init_bob`: `DHs` is Bob's pair, `RK = SK`, `NHKs = NHKb`, `NHKr = HKa`.

**Header** (40 bytes): `dh_pub(32) || pn(4) || n(4)`

**Encrypted header** (96 bytes): `iv(16, random) || AES-256-CBC(PKCS7(header)) (48) || HMAC-SHA256(auth, iv||ct)(32)`

**Message ciphertext**: `AES-256-CBC(enc, iv, PKCS7(padded_pt)) || HMAC-SHA256(auth, AD' || ct)(32)`,
where `AD' = len(AD)(4) || AD || enc_header` and `AD` is empty, so `AD' = 00000000 || enc_header`.

**Padmé** (inside the ratchet plaintext): `len(pt)(4) || pt || 0x00…`. The total length is
`max(padme(4+len), 64)`, where `padme(L)` rounds `L` up by clearing its low `E − S` bits
(`E = ⌊log2 L⌋`, `S = ⌊log2 E⌋+1`).
A 5-byte message gives 64 bytes of padded plaintext, 80 bytes of CBC output and a
112-byte ciphertext; the header is always 96 bytes.

**Skipped keys** are keyed by `(HK, n)`, as in Python's HE mode. `MAX_SKIP` = 1000 per
chain (`Nr + MAX_SKIP < until` → `E2EE_ERR_SKIP`). In addition, the C library caps the
total number of stored skipped keys at 2000 and evicts the oldest first. Python has no
total cap. This does not change the wire format.

**Serialized state, version 1**
```
"E2EE" | 0x01 | role(1: 0=Bob, 1=Alice) | flags(2)
DHs_priv | DHr | RK | CKs | CKr | HKs | HKr | NHKs | NHKr      (32 bytes each, zeros if absent)
Ns(4) | Nr(4) | PN(4) | send_addr(32) | recv_addr(32)
n_skipped(4) | n_skipped * { HK(32) | n(4) | MK(32) }
SHA-256(all preceding bytes)(32)      -- detects corruption only, it is NOT authentication
flags: bit0 DHr, bit1 CKs, bit2 CKr, bit3 HKs, bit4 HKr, bit5 NHKs, bit6 NHKr
```
`DHs_pub` is recomputed on load. Unknown versions or flags, a wrong length or a
checksum mismatch give `E2EE_ERR_FORMAT`.

## Behaviour of the Python reference, and how the port handles it

1. **Decryption in `protocol.py` was not transactional** (fixed in the Python reference by
   commit `dab1093`, which snapshots and restores the state; the text below describes the
   earlier behaviour). `_decrypt_he` advanced `CKr`/`Nr`,
   stored skipped keys and performed the DH ratchet **before** the MAC was checked, and
   `_try_skipped_he` deleted the skipped key **before** decrypting. Notes at a PBB address are
   public, and `/addnote` accepts any `to`. So any participant could copy the encrypted header of
   a genuine note and post it at the same address with a garbage ciphertext. A receiver that
   processed the junk note first consumed the message key, so the genuine note then failed, and
   the middleware retried the junk note on every poll, pushing the chain further out of sync.
   A replayed old note whose header still decrypted under `HKr` had the same effect. This was a
   denial-of-service bug, not a confidentiality bug. The **C port has the same protection**
   (snapshot/rollback) **with no wire change**: a junk note returns `E2EE_ERR_AUTH` and leaves
   the state intact. **App requirement:** try every note found at the current receive address
   until one decrypts, as `inbox_for` does, rather than only the first.
2. **The address chain assumes in-order reading.** `next_address = HKDF(mk, salt=current recv address)`.
   If a message is decrypted out of order from skipped keys, the receiver derives a
   next address that the sender never used. That direction's PBB address chain then stays
   out of sync. On a real PBB this cannot happen, because message n+1 can only be found after
   decrypting message n. Skipped keys therefore only matter when the transport reorders
   messages, or when a sender re-encrypts at an uncommitted address. The C port mirrors Python
   exactly (`tests/test_e2ee.c` `test_serialize` documents it).
3. **Python allows an unbounded number of skipped keys across chains.** The C port caps the total at 2000, as described above.
4. **Header parsing.** Python's `hdecrypt` accepts encrypted headers of any length.
   Its `Header.deserialize` does not check the 40-byte length. The C port accepts
   only 96-byte encrypted headers that decrypt to exactly 40 bytes. Python always produces
   that shape, so nothing changes for real traffic.
5. **Counter overflow.** Python raises `OverflowError` when `n` or `pn` passes 2³²−1. C returns `E2EE_ERR_STATE`.
6. **Unrelated to HE mode:** basic (non-HE) mode decryption was broken in Python (a signature
   mismatch in `_decrypt_basic`, also fixed by `dab1093`). It is not used and is not ported. `DoubleRatchet.retrieve_address` derives from `CKs`
   rather than a message key and is never called. It is not ported.

## DAG bulletin-board core (`e2ee_dag.h`)

Each iPhone is a peer: it keeps its own copy of the bulletin-board DAG, mines its own
notes, validates notes from other peers and gossips them. The Python node is the
bootstrap peer. The same note has the same hash on every peer.

**Note identity** (identical to `Note.canonical_bytes` / `compute_hash`):

```
sha256_hex( json.dumps({"content","parents"(sorted),"nonce","timestamp","pubkey"},
                       sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8") )
```

That is `{"content":…,"nonce":N,"parents":[…sorted…],"pubkey":null|"hex","timestamp":T}`.
Strings are escaped exactly like CPython's `json.dumps(ensure_ascii=False)`:
`\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`, other bytes < 0x20 as `\u00xx` (lowercase
hex), and everything else as raw UTF-8 (including DEL, `/` and U+2028). A note is valid
when its hex hash starts with `difficulty` zeros (`NoteDAG._meets_target`). Mining
searches the nonce from 0, like `NoteDAG.mine`. The canonical prefix is hashed once and
only `nonce || suffix` is rehashed per try.

| Function | Behaviour |
|---|---|
| `e2ee_dag_create(difficulty, &d)` | difficulty 0..64 (the node uses 3) |
| `e2ee_dag_add_local(d, content, pubkey, ts, &json, hash)` | k=2 distinct tips, picked uniformly at random (`SecRandomCopyBytes` + rejection sampling); fewer if there are fewer tips; `[]` on an empty DAG. Then mine and insert |
| `e2ee_dag_insert_json(d, note, hash)` | validate and insert one remote note; idempotent |
| `e2ee_dag_insert_many_json(d, json, &rejected)` | `{"notes":{hash:note}}` (`/getnotesjson`) or `{"notes":[…]}`; returns the number of new notes |
| `e2ee_dag_has / count / tip_count` | tip = present note that no note references (`child_count == 0`) |
| `e2ee_dag_inventory_json` | `{"hashes":[…]}`, insertion order (for gossip "what do you have") |
| `e2ee_dag_notes_json(d, to)` | `{"notes":{hash:note}}`, like `/getnotesjson[?to=]` |
| `e2ee_dag_get_notes_json(d, {"hashes":[…]})` | the requested notes that exist, sorted by hash, deduplicated |
| `e2ee_dag_missing_parents_json` | parents referenced but absent, sorted (what to fetch next) |
| `e2ee_dag_serialize / deserialize` | `{"version":1,"difficulty":D,"notes":[…]}`. Deserialize re-validates every note and also accepts Python's `NoteDAG.to_json()` |

All returned strings are compact, deterministic UTF-8 JSON. Release them with
`e2ee_string_free`. Errors are `e2ee_result` codes: `E2EE_ERR_FORMAT` for malformed
JSON or a bad field, `E2EE_ERR_AUTH` when the proof of work fails or a note is filed
under the wrong hash, and `E2EE_ERR_ARG` for bad local input.

**Validation of remote notes.** Python does not validate notes at all; the C core is
stricter. `content` is a string of at most 64 KiB of UTF-8. `parents` holds at most 8
distinct 64-char lowercase hex strings. `nonce` and `timestamp` are JSON integers in
int64 range. `pubkey` is `null` or 64 lowercase hex. Unknown fields are ignored, and a
known field that appears twice is rejected. As in `Note.from_dict`, a missing `parents`
defaults to `[]`, a missing `nonce` to 0 and a missing `pubkey` to `null`. Unknown
parents are accepted and stored as placeholders, so a parent that arrives later does
not become a tip.

**Thread safety:** none. The caller must serialize all calls on one `e2ee_dag`
(a Swift actor or a lock). The hash table is indexed with SipHash-2-4 under a random
per-DAG key, so peers cannot force probe collisions with chosen parent hashes.

### Python quirks found while porting the DAG

* Lone surrogates (`"\ud800"`) are accepted by `json.loads`, but `compute_hash` then
  raises `UnicodeEncodeError`, so such a note can never be hashed in Python. C rejects
  any lone surrogate, in any string of the document.
* `Note.from_dict` coerces types: `int(1.0)`, `int("5")` and `int(True)` all work, and a
  non-string `content` is hashed as whatever JSON type it is. C accepts only integer
  literals and string content. Python ints are unbounded; C limits them to int64.
* `/addnote` does not check `to`, so the Python node can mint a note whose `pubkey` is
  not a 64-hex address (or not even a string). The C core rejects such notes. Clients
  send `send_address.hex()`, which is lowercase.
* Duplicate parents are possible in Python (`child_count` is then incremented twice).
  C rejects them; `select_parents` never produces them.
* `json.loads` keeps the last value of a duplicated key. C rejects duplicated note
  fields rather than guessing.
* `/getnotesjson` goes through `jsonpickle.encode`, which uses `ensure_ascii=True`
  (`\uXXXX` and surrogate pairs on the wire). C decodes it to the same code points, so
  the hash is unchanged.
* `NoteDAG.child_count` counts absent parents too. C keeps the same placeholders
  (reported by `e2ee_dag_missing_parents_json`), so `tip_count` matches Python.

## Security notes

* Primitives: X25519 (Monocypher), HKDF-SHA256 (built on CommonCrypto `CCHmac`),
  AES-256-CBC + HMAC-SHA256 encrypt-then-MAC, as recommended by the Signal spec §7.2. Tags
  are compared in constant time. The MAC is verified before decrypting, so there is no
  CBC padding oracle.
* Randomness comes only from `SecRandomCopyBytes`. A failure returns `E2EE_ERR_RNG`.
  The library never falls back to a weaker source.
* Secrets are wiped with `crypto_wipe` when a session is freed, on rollback, and in
  temporary buffers. The skipped-key array grows with malloc+copy+wipe instead of `realloc`,
  so no stale copies are left behind.
* The invite carries `SK`, `HKa` and `NHKb` **in clear**. Anyone who sees the QR code or
  link can read the conversation. It must travel over an authenticated, confidential
  out-of-band channel. There is no X3DH and no identity keys, so there is no
  cryptographic authentication of the peer beyond possession of the invite.
* Metadata: Padmé hides exact lengths (worst-case overhead about 12%, plus the 64-byte
  minimum). PBB addresses are unlinkable without the keys. The note size still
  reveals the Padmé bucket.
* **Secure Enclave:** the Secure Enclave only supports P-256, so it **cannot hold the
  X25519 ratchet keys**. All ratchet secrets live in process memory and in the serialized blob.
* **Future work:** wrap the persisted state with a Secure Enclave P-256 key (ECIES via
  `SecKeyCreateEncryptedData`, `.eciesEncryptionCofactorX963SHA256AESGCM`) and store the
  wrapped blob in the Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Other
  options: authenticate the state blob, and make the address advance on decrypt independent
  of out-of-order delivery (that would need a protocol/wire change).
