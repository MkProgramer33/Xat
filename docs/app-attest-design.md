# App Attest — design (spec §4.3)

Status: **design only.** `xat/xat/Security/AppAttest.swift` contains the client API shape. It
compiles, and nothing calls it. There is no server verifier, no entitlement, and no gate. This
document explains the mechanism, the proposed integration with the DAG node, and what is needed
before anyone implements it.

Sources cited by Apple documentation title (check current wording before relying on details):
- *Establishing your app's integrity* (DeviceCheck / App Attest client flow).
- *Validating apps that connect to your server* (server-side verification of attestation and
  assertions).

## 1. Why this exists

Everything in §4.2 (integrity checks) runs on the device. An attacker who controls a jailbroken
or instrumented device can patch the check or hook the API it calls. The only check that can't
be patched on that device is one whose result is verified by a party the device doesn't control.
App Attest is Apple's mechanism for that: it proves, to a server, that a genuine copy of this
app, on genuine Apple hardware, generated a particular key. The server decides what to trust.

It addresses threat **Ad5** (patched or repackaged clients, scripted bots that reproduce the
protocol) in the spec's threat model. It does not address Ad1–Ad4.

## 2. How App Attest works

**Key in the Secure Enclave.** `DCAppAttestService.shared.generateKey` creates a P-256 key pair
inside the Secure Enclave and returns a *key id* (an identifier of the public key, not the key).
The private key never leaves the enclave. The key id is safe to store in the Keychain; this
project uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` so it is not backed up or synced.

**Attestation (once per key).** `attestKey(keyId, clientDataHash:)` where
`clientDataHash = SHA-256(serverChallenge)`. Apple returns a CBOR *attestation object*:

- `fmt = "apple-appattest"`.
- `attStmt.x5c` — a certificate chain: a credential certificate issued by an Apple intermediate,
  which chains to the **Apple App Attest Root CA**. The credential certificate carries an
  extension (OID `1.2.840.113635.100.8.2`) containing the nonce.
- `attStmt.receipt` — an opaque receipt used later for Apple's fraud risk metric.
- `authData` — relying-party ID hash, flags, a sign counter (0 at attestation), the AAGUID, and
  the credential id (which equals the key id).

**Server verification of the attestation** (all of these, in order):
1. Parse the CBOR; check `fmt`.
2. Verify the `x5c` chain up to the Apple App Attest Root CA (pinned in the verifier).
3. Compute `nonce = SHA-256(authData || clientDataHash)` and check it equals the nonce in the
   credential certificate extension. `clientDataHash` is recomputed by the server from the
   challenge it issued, never taken from the client.
4. `rpIdHash` in `authData` must equal `SHA-256("<TeamID>.<bundleID>")`.
5. The credential id must equal `SHA-256` of the credential public key (as Apple defines it) and
   must match the key id the client reports.
6. `aaguid` tells the environment: `appattestdevelop` for development builds, `appattest` followed
   by 7 zero bytes for production. The server must reject the wrong environment for its
   deployment.
7. Store the credential public key, the key id, and the sign counter (0). Use the stored record
   for all later assertions.

**Assertion (per protected request).** `generateAssertion(keyId, clientDataHash:)` where the
client computes `clientDataHash = SHA-256(requestBody || serverChallenge)`. The result is a CBOR
object with `signature` and `authenticatorData`.

**Server verification of an assertion:**
1. Recompute `clientDataHash` from the request actually received (body bytes as sent) and the
   challenge it issued. Reject if the challenge is unknown, used, or expired.
2. Verify `signature` (ECDSA P-256) over `authenticatorData || clientDataHash` with the stored
   credential public key.
3. `rpIdHash` must match, as above.
4. The sign counter in `authenticatorData` must be **strictly greater** than the stored counter.
   Store the new value atomically with the check. This is the replay defence (§4 below).

## 3. Why verification must be off-device

The client can produce any bytes it likes, and it can run any code the attacker wants. A
client-side "attestation OK" flag proves nothing, because the attacker writes that flag. The
verifier must be on a server the attacker does not control, and it must use Apple's root CA, not
anything the client ships. For this project the verifier would run on the DAG node
(`E2EE/dag/main.py`), which is itself a peer, not an authority; see the trust caveats in §5.

## 4. Proposed integration with this project

Endpoints on the Python node (`E2EE/dag/main.py`), added alongside the existing routes
`/putnotes`, `/getnotesbyhash`, `/identity`, `/register`, `/peers`, `/inventory`:

| Endpoint | Purpose |
|---|---|
| `GET /attest/challenge` | Issue a random 32-byte nonce with a short TTL (e.g. 5 min), single use. |
| `POST /attest` | Body: `{keyId, attestation, challengeId}`. Verify as in §2, store the credential record, and return a **client token** (opaque, random, bound to the key id, with an expiry). |
| `POST /putnotes`, `POST /getnotesbyhash` | Require header `X-App-Assertion` (an assertion over the request body plus a server challenge) **or** a valid client token, depending on the mode (below). |

**Replay protection.** Two layers. (a) The challenge is single-use and expires. (b) The sign
counter must increase on every assertion, so an assertion that was captured and resent is
rejected even if the challenge is still fresh, since the counter has moved on. The counter update
and the check happen in one transaction.

**Client token.** Attestation is slow and needs a network round trip, so after a successful
`POST /attest` the node issues a token for a limited period. The protected endpoints accept the
token for ordinary traffic. Assertions are then needed for the requests the design cares about
most (writes: `/putnotes`), with the token covering reads. This split is a choice to make when
implementing; the token must not be a bearer secret that replaces the assertion for writes.

**Peers that do not support attestation.** Not every node will run the verifier, and a phone
may run on a Simulator or an old device. Three modes, chosen per deployment and documented in
the memoria:
- **Off** (current behaviour): no check. This is the only mode that exists today.
- **Observe:** log whether each request was attested and count failures; never reject.
- **Enforce:** reject unattested writes. Only enable once the fraud metric (below) shows an
  acceptable false-positive rate on real devices.

A P2P node that does not attest is not treated as hostile. Node-to-node gossip (`/register`,
`/inventory`, `/getnotesbyhash` between nodes) is authenticated by key pinning (§4.1), not by App
Attest, because App Attest identifies apps, not nodes. Only phone-originated requests are gated.

**Fraud-risk metric.** The attestation receipt can be sent to Apple's fraud risk metric service,
which returns a score for the device. Record the score per key in the observe mode and use it as
an input to the enforce decision. Check the current Apple documentation for the endpoint and rate
limits; they are not reproduced here.

## 5. Threats and limits

**Mitigates**
- Patched or repackaged clients: an app that has been modified or re-signed with another
  identity cannot produce a valid assertion for this bundle ID and team (the RP ID hash and the
  Secure Enclave key differ).
- Scripted bots: a script that does not run on a genuine device cannot obtain an attested key,
  and one that replays requests fails the counter check.

**Does not mitigate**
- A genuine device that is compromised or running a hooked app. An attacker who is inside a
  genuine app on a genuine device can ask App Attest to sign whatever the app sends. App Attest
  proves *what app* signed, not *what the user intends*. It narrows the attacker to the genuine
  app's own behaviour; the on-device checks in §4.2 and the Secure Enclave envelope in §4.5 are
  still needed.
- Attacks on the node itself (Ad3). A malicious node can refuse attestation or lie about
  verification results it passes to peers.
- Key pinning and the rest of the transport (§4.1); App Attest does not authenticate the node.

**Availability.** App Attest requires Apple's service. If it is unreachable, or the device is
offline, an attestation can't be obtained. In enforce mode that blocks legitimate users. The
design must fail open for reads and degrade gracefully for writes, and the observe mode exists
for this reason.

**Privacy.** The key id, the attestation, and the receipt are device identifiers. Store only what
verification needs (credential public key, key id, counter, risk score), keep it on the node that
issued the challenge, and don't send any of it to a third party other than Apple's documented
endpoints. Do not include the user's name, email, or team identity in challenges or logs.

**Environment.** On the Simulator, `DCAppAttestService.shared.isSupported` is false. Tests of the
verifier therefore use recorded attestation and assertion fixtures, plus a physical device for
end-to-end checks. The Simulator build of `AppAttest.swift` only checks that the code compiles.

## 6. What is needed to implement it later

1. **Apple account and identifiers.** A paid Apple Developer team (the Team ID is already in the
   project as `DEVELOPMENT_TEAM`). An App ID for the bundle identifier with the **App Attest**
   capability enabled, and the entitlement `com.apple.developer.devicecheck.appattest-environment`
   set to `development` or `production` in the app's entitlements file. The entitlement file
   does not exist in the repository yet; creating it requires editing the Xcode project, which is
   outside this design.
2. **A physical iPhone** for testing. The Simulator cannot produce attestations.
3. **A verifier on the node**, in Python:
   - CBOR parsing (e.g. `cbor2`) and X.509 chain verification against the Apple App Attest Root CA,
     which is distributed by Apple and must be pinned in the repository with its fingerprint.
   - Challenge store with TTL and single use; per-key credential store with an atomic counter.
   - Unit tests with recorded fixtures, including negative cases: wrong `rpIdHash`, bad nonce,
     wrong AAGUID for the environment, counter not increasing, challenge replay, unknown key id.
4. **Client wiring** behind a feature flag, starting in observe mode. Then the `AppAttest` wrappers
   are called from a single gate, and the existing `SecurityPolicy` decides how to react to
   failures (log, warn, or restrict), as §4.2 does for integrity findings.
5. **Evidence for the memoria:** a physical-device run showing attestation succeed, an assertion
   accepted, a tampered request rejected, and a replayed assertion rejected.

## 7. Open decisions (for the user)

- Which mode ships first (observe is the recommendation).
- Whether writes only, or reads too, require an assertion. The recommendation above is writes
  require it, reads use the token.
- Whether the node operator or the user owns the Apple developer account for a public node. This
  determines who can enable enforce mode.
