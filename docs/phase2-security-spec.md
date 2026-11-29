# Phase 2 — Security measures specification

> Status: **draft for approval**. Nothing in here is implemented yet. Once you approve it,
> each numbered task below is launched as an Orca worker.
> Scope decided with the user on 2026-11-29.

## 0. Goal

Phase 1 produced a functional E2EE P2P chat (C crypto + DAG core in `libe2ee`, SwiftUI app
`xat`, Python public nodes). Phase 2 adds **application-level security measures** so the app
can be presented as a hardened client — the kind of hardening a certification entity checks on
an SDK / `.ipa`. The measures are, in the user's words:

- Counter-measures for **MitM**
- Counter-measures for **dynamic tampering**
- Counter-measures for **patching** (App Attest)
- Counter-measures for **reverse engineering** (code obfuscation)
- Correct handling of **sensitive data** (keys and notes) using the **Secure Enclave**

Honest framing used throughout (and to be used in the memoria): on a device the attacker
controls, on-device checks are **deterrents that raise cost**, not guarantees. The only
non-patchable anchor is **server-side attestation** (App Attest). This is stated explicitly for
each measure instead of claiming unbreakable protection.

## 1. Decisions (locked)

| Topic | Decision |
|---|---|
| Secure Enclave scope | **Wrap all local storage** — SE P-256 key (ECIES) encrypts the whole on-disk state (ratchet secrets + message history + pending invite), optional biometric/passcode gate. |
| App Attest | **On-device integrity checks implemented now; App Attest design-only** in the memoria (needs an off-device verifier + physical device + real Team ID). |
| Obfuscation | **Compiler hardening only** — Release build settings (strip symbols, no dSYM leakage, disable assertions). No custom obfuscator, no SwiftShield. |
| Execution | **Plan first (this doc), then build task by task.** |
| MitM | Public-key **pinning** for nodes (see §4.1). |

## 2. Threat model (brief)

**Assets.** (A1) message plaintext; (A2) ratchet secrets & session state at rest; (A3) the
invite (bootstraps a session — possession = authentication today); (A4) metadata (which
addresses a phone reads, when it connects); (A5) app integrity (that the running app is the
genuine, unmodified client).

**Adversaries.** (Ad1) passive network observer; (Ad2) active MitM on the node link / hostile
LAN device; (Ad3) a malicious or compromised public node; (Ad4) someone with physical access to
an unlocked/locked device; (Ad5) an attacker running the app on a jailbroken device or under a
debugger, or shipping a patched build.

**Mapping measure → threat.**

| Measure | Primarily addresses | Residual risk (documented) |
|---|---|---|
| Node key pinning (§4.1) | Ad2 (and Ad1) on the HTTPS link | A compromised legit node (Ad3) still sees addresses/timing; LAN link is separate (§4.1.d) |
| On-device integrity (§4.2) | Ad5 | Patchable on a controlled device; deterrent only |
| App Attest *design* (§4.3) | Ad5 (the real anchor) | Not implemented in this phase |
| Compiler hardening (§4.4) | Ad5 reverse engineering | Does not stop a determined RE; raises cost |
| Secure Enclave at rest (§4.5) | Ad4 | Does not protect a running, unlocked app; SE can't hold X25519, only wraps |

Not in scope this phase (already tracked as future work): NAT hole punching, push, DAG pruning,
identity keys / X3DH, LAN authentication, metadata minimisation.

## 3. Where the code goes

New Swift group `xat/xat/Security/` with one type per concern, each independently testable and
documented (so the work reads as deliberate for the memoria):

- `Security/NodePinning.swift` — pinning policy, folded into `NodeTrustDelegate`.
- `Security/IntegrityChecks.swift` — debugger / jailbreak / injection / signature checks.
- `Security/AppAttest.swift` — **design-only stub + doc comments** (no runtime gate).
- `Security/SecureStore.swift` — SE-backed envelope encryption of the state file.
- `Security/SecurityPolicy.swift` — one place that wires them together and decides reactions
  (log, warn, refuse to run) so behaviour is centralized and configurable per build.

C side (`libe2ee`) is unchanged except possibly exposing a helper if envelope encryption is
done in C (decision in §4.5 — default is Swift/CryptoKit).

## 4. The measures

### 4.1 MitM — node public-key pinning

**Goal.** Stop an active MitM (Ad2) from impersonating a node on the HTTPS link. Today
`NodeTrustDelegate` accepts *any* certificate (documented dev-only).

**Approach.** The node certificates are self-signed and currently regenerated每 start. Two
sub-tasks:
- **Node side:** make each node use a **stable** self-signed cert/keypair persisted on disk
  (generate once, reuse), and expose its **SPKI SHA-256 pin** (base64) at a `/identity`
  endpoint and in `/peers` entries. (Small change in `E2EE/dag/`.)
- **App side:** pin the **public key (SPKI hash)**, not the cert (survives cert renewal). When a
  seed is added, the app records its pin on first contact (TOFU) or the user pastes it with the
  seed URL; learned nodes carry their pin in `/peers`. `NodeTrustDelegate` validates the
  presented leaf's SPKI hash against the stored pin for that host; mismatch ⇒ reject.
- **Honest note for memoria:** self-signed + TOFU pinning defeats the passive and
  later-arriving MitM, but a MitM present at the *very first* contact can still plant its key.
  A production design distributes pins out-of-band (shipped seed list, signed peer records).
- **LAN link (d):** the Bonjour TCP link is plain/unauthenticated. Minimum this phase: document
  it; optional stretch: wrap LAN frames in TLS (PSK derived from a shared value) — **default:
  document only**, keep LAN as known limitation.

**Testing.** Unit test the pin-matching logic (good pin, rotated cert same key = pass; different
key = fail). Manual: point the app at a node with the wrong key, confirm refusal; MitM proxy
(mitmproxy) in front of a node is rejected. Simulator is fine.

### 4.2 Dynamic tampering — on-device integrity checks

**Goal.** Detect that the app runs in a hostile runtime (Ad5): debugger attached, jailbroken
OS, injected dylibs, or a broken code signature.

**Checks (all on-device, no server):**
- **Debugger:** `sysctl` `KERN_PROC` `P_TRACED` flag; optionally `ptrace(PT_DENY_ATTACH)` in a C
  shim for Release.
- **Jailbreak heuristics:** existence of `/private/var/jailbreak` style paths, ability to
  `open`/`stat` outside the sandbox, presence of Cydia/Sileo URL schemes, suspicious dylibs in
  `_dyld_image_count()` / `_dyld_get_image_name()` (Substrate/Frida), writability of `/`.
- **Injection:** scan loaded images for known hook frameworks; check for `DYLD_INSERT_LIBRARIES`
  in the environment.
- **Signature/bundle:** sanity-check the embedded provisioning / that the bundle id and team
  match expected at runtime.

**Reaction (via `SecurityPolicy`):** configurable — Debug logs only; Release can degrade (e.g.
refuse to load the enclave key / wipe session) or warn. Default Release reaction: **warn + log,
do not hard-crash** (crashing is itself a signal and hurts usability); make it a one-line policy
switch so the memoria can discuss the trade-off.

**Honest note:** every one of these is bypassable on a controlled device (patch the check,
hook the API). They are layered deterrents; the real anchor is §4.3. Say so.

**Testing.** Unit-test the pure logic (parsing image lists, sysctl result interpretation) with
injected fakes. Manual: run under the Xcode debugger (must detect), on a jailbroken device if
available (out of scope to require one). Simulator detects the debugger case.

### 4.3 Patching — App Attest (design-only)

**Deliverable this phase:** `Security/AppAttest.swift` containing the **client-side API shape**
(`DCAppAttestService` availability check, key generation, `attestKey`, `generateAssertion`) as
documented stubs that compile but are **not wired into a gate**, plus a memoria section:

- How App Attest works: SE-generated key → Apple-signed attestation → **server verifies against
  the App Attest root CA** → per-request assertions signed over a server challenge.
- Why it must be server-verified (attacker controls the device).
- What a production deployment needs: real Team ID / App ID with the App Attest capability, a
  verifier endpoint on the node, a physical device (no Simulator).
- How it would plug into this project: a `/attest` endpoint on the Python node issuing a client
  token required by `/putnotes` and `/getnotesbyhash`.

**No runtime behaviour change, no server work, no account needed.** Clearly future work.

### 4.4 Reverse engineering — compiler hardening

**Goal.** Make a shipped `.ipa` harder to read; remove debug aids.

**Release build settings (xcconfig, documented):**
- `STRIP_INSTALLED_PRODUCT = YES`, `STRIP_STYLE = all`, `DEPLOYMENT_POSTPROCESSING = YES`.
- `GCC_GENERATE_DEBUGGING_SYMBOLS = NO` for Release (or keep dSYM but **don't ship it**;
  document dSYM handling).
- `SWIFT_OPTIMIZATION_LEVEL = -O`, `SWIFT_COMPILATION_MODE = wholemodule`,
  `ENABLE_TESTABILITY = NO`, `SWIFT_ACTIVE_COMPILATION_CONDITIONS` without `DEBUG`.
- Disable assertions (`-assert-config Release`), `ENABLE_NS_ASSERTIONS = NO`.
- Confirm `#if DEBUG`-only code (test hooks, the e2e launch args) is compiled out.

**Deliverable:** a `Release.xcconfig` applied to the `xat` target, a short section in
`RUNNING.md`/memoria, and a before/after note (e.g. `nm`/`strings` on the Release binary showing
symbols stripped). **Explicitly document** that symbol/string/control-flow obfuscation is a
commercial-tool concern (iXGuard/DexGuard) and out of scope.

**Testing.** Build Release, run `nm -a` / `strings` to show reduced symbols; app still launches
and e2e still passes.

### 4.5 Sensitive data — Secure Enclave envelope encryption (wrap all storage)

**Goal.** Protect A2/A3 at rest (Ad4). Today `StateFile` writes `conversations.json` with
`.completeFileProtection` and excluded-from-backup — good, but not wrapped by a hardware key.

**Approach (envelope encryption):**
- Generate a **P-256 key in the Secure Enclave** (`kSecAttrTokenIDSecureEnclave`,
  `SecKeyCreateRandomKey`), non-extractable, access control
  `kSecAccessControlPrivateKeyUsage` + `.biometryCurrentSet`/`.devicePasscode` (optional gate —
  make it a policy flag). CryptoKit `SecureEnclave.P256.KeyAgreement` is the ergonomic path.
- Encrypt the serialized state with a symmetric key via **ECIES** (`eciesEncryptionCofactorX963SHA256AESGCM`)
  or CryptoKit HPKE/AES-GCM with an SE-derived key. Write the ciphertext (replacing the plain
  JSON). Decrypt on load (requires the SE key, which never leaves the enclave; optionally gated
  by biometrics).
- Keep `.completeFileProtection` + no-backup as defence in depth.
- **Migration:** on first run of the new build, read the existing plain `conversations.json`
  (phase-1 format), re-encrypt, delete the plaintext. Document that pre-migration backups aren't
  protected.
- **Where:** Swift/CryptoKit in `Security/SecureStore.swift` wrapping `StateFile`. (C not needed;
  note in memoria that SE holds a P-256 key that *wraps* storage — it cannot hold the X25519
  ratchet keys themselves, which is a deliberate, documented limitation.)

**Honest note:** protects data at rest / stolen-device; does **not** protect a running unlocked
app (keys are usable then by design). Biometric gate narrows the window.

**Testing.** Unit/integration: round-trip encrypt→decrypt via SE on a device; on **Simulator**
the Secure Enclave is emulated (works on recent Xcode) — verify, and fall back to a software key
with a clear `#if targetEnvironment(simulator)` note if needed. Migration test from a plain
phase-1 file. Confirm the file on disk is ciphertext (no plaintext `"text"` visible).

## 5. Task breakdown (for Orca workers, after approval)

Independent tasks run in parallel (≤4). Model per task optimised for cost.

| ID | Task | Depends on | Suggested model |
|---|---|---|---|
| S1 | Node stable cert + `/identity` pin + `/peers` pin field (`E2EE/dag/`) + tests | — | Haiku |
| S2 | App-side key pinning in `NodeTrustDelegate` + `PeerManager` pin storage/TOFU + unit tests | S1 (for e2e) | Sonnet |
| S3 | `Security/IntegrityChecks.swift` + `SecurityPolicy` + C `PT_DENY_ATTACH` shim + unit tests | — | Sonnet |
| S4 | `Security/SecureStore.swift` SE envelope encryption of `StateFile` + migration + tests | — | Sonnet (high) |
| S5 | `Release.xcconfig` compiler hardening + `nm`/`strings` evidence + e2e still green | — | Haiku |
| S6 | `Security/AppAttest.swift` design stub + memoria section (design-only) | — | Haiku |
| S7 | Memoria chapter: threat model + per-measure writeup + honest limitations (consolidates S1–S6 evidence) | S1–S6 | Sonnet |

Integration/e2e re-run (two simulators + nodes, pinning on, SE storage on) folded into S2/S4
reports or a final S8 verification task.

## 6. Prerequisites / open items the user owns

- **Physical iPhone + Apple Team ID:** only needed to *test* App Attest for real — and we chose
  design-only, so **not required** this phase. The other four measures test on the Simulator
  (SE is emulated; pinning, integrity-debugger, hardening all work). Flag if you later want S6
  upgraded to a real verifier.
- **Secure Enclave on Simulator:** recent Xcode emulates it; if your Simulator build can't
  create an SE key, S4 falls back to a software key under `#if targetEnvironment(simulator)` and
  documents it — the device build still uses real SE.
- **Keep the Mac awake** (`caffeinate -dims`) while workers run (sleep killed a worker before).

## 7. Appendix — two things you asked about in your notes

### 7.1 How Bonjour works here (short)
Bonjour = Apple's zero-config service discovery (mDNS + DNS-SD) over the local link. Each phone
runs an `NWListener` that **advertises** a service of type `_xat._tcp` in the `local.` domain;
every device on the same L2 network multicasts/queries mDNS (UDP 5353) and an `NWBrowser`
**discovers** the advertised instances without any central registry. On resolve, the browser
gets the peer's IP+port and opens a normal TCP connection; the app then speaks its own
length-prefixed JSON gossip (`hello/inv/getnotes/notes/peers`). It only works on the **same
local network** (it does not cross routers/NAT), which is why it's the "every node is down but we
share Wi-Fi" fallback. A full write-up (framing, deduplication by `node_id`, how peer exchange
rides over it) can be its own doc if you want it for the memoria.

### 7.2 Invite handling — worth a closer look
Today the 129-byte invite (`0x01 ‖ SK32 ‖ HKa32 ‖ NHKb32 ‖ bob_pub32`) **is** the authentication:
anyone who gets it can become the peer. Security implications to analyse in the memoria: it
carries the root secret in the clear (QR/paste), no identity binding, no forward protection if
leaked before first use, replay/duplicate-accept behaviour. This overlaps with the "no identity
keys / X3DH" future-work item and is the natural place to discuss MitM-at-first-contact from
§4.1. Can be a dedicated analysis task if you want it in scope.
