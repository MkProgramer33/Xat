****# Theses possible progression

> Extracted and structured from a technical deep-dive session based on [[Chat Application with End-to-End Encryption|Chat Application with End-to-End Encryption]], the Session paper (arXiv:2002.04609v3), and the Blockchain-Based Chat Application paper.

---

## The Core Feeling — Why You're Not Lost

The sensation that "everything is invented" is a sign you've read enough to understand the space. What is **not** invented is the right **combination** of approaches and the right **tradeoffs**. That's where your thesis lives.

Your main idea — using blockchain as the actual message transport bus, not just for node validation — is genuinely underexplored.

---

## State of the Art — What Each App Does (and Fails At)

### Signal
- Uses the **Double Ratchet Algorithm** (X3DH key exchange + symmetric ratchet)
- Provides **Perfect Forward Secrecy (PFS)** and **Break-in Recovery** (self-healing)
- ❌ Requires a phone number
- ❌ Runs on centralized servers → single point of coercion
- ❌ Signal Inc. can see your social graph (who talks to whom, when, how often)

### Telegram
- Uses its own **MTProto** protocol
- E2EE only in "Secret Chats" — **not by default**
- Group chats are **never E2EE**
- All messages pass through Telegram servers in plaintext (for them)
- ✅ Fast and feature-rich
- ❌ Architecturally the most insecure of the major players

### Session (arXiv:2002.04609v3)
- No phone number — identity is a **public-key pair (Ed25519)**
- Uses **3-hop onion routing** for IP obfuscation
- Uses **Arbitrum (Ethereum L2) blockchain** only as a **validator registry** and **economic Sybil-resistance mechanism** — NOT for message storage
- Messages live on ephemeral swarms of nodes and expire
- The **Session Protocol** is stateless → sacrifices PFS in 1-on-1 chats for reliability on decentralized networks
- ❌ Explicitly lists **traffic analysis resistance** as future work

### Briar
- Routes everything through **Tor**
- Also supports **Bluetooth and WiFi mesh** (useful for disaster scenarios)
- ❌ Bluetooth/proximity networking leaks physical-layer metadata: you don't need traffic analysis, you just walk up and see who's near whom

---

## Critical Gaps Nobody Has Fully Solved

### 1. Traffic Analysis Resistance
All low-latency onion routing (Tor, Session's onion requests) is vulnerable to a **Global Passive Adversary (GPA)** — an entity monitoring both ends of a connection. The solution is a **mixnet** (delay + batch messages), but this hurts real-time UX. The anonymity/latency tradeoff is genuinely unsolved for messaging.

### 2. Blockchain as Message Transport ← Your Core Idea
Currently no serious messenger uses a public blockchain as the actual message queue. Session uses it only for node staking. The naive Blockchain-based chat paper stores plaintext hashes on Ethereum — it's built for traceability, not privacy (the opposite goal). The real research question: *can you use a public blockchain as a censorship-resistant, permissionless message bus while preserving privacy?*

### 3. Post-Quantum Cryptography Readiness
The entire field is built on elliptic curve cryptography (X25519, Ed25519). NIST standardized its first post-quantum algorithms in 2024:
- **CRYSTALS-Kyber** → key exchange
- **CRYSTALS-Dilithium** → digital signatures

Signal has added PQXDH (hybrid X25519 + CRYSTALS-Kyber) but no full migration exists anywhere. This is timely.

### 4. The "No Backdoor" Architecture Problem
Your question: *"How can I be sure there's no backdoor? Build it yourself."* Formally, this is the **self-sovereign reproducible builds** problem. Even open-source software can have backdoors inserted between source code and compiled binary. Solutions involve deterministic builds + user-controlled infrastructure.

### 5. Group Chat Scaling with E2EE
Session describes the tension between key rotation cost and group size. **MLS (Messaging Layer Security, RFC 9420, 2023)** solves this with a tree-based key structure that reduces rotation cost from **O(N)** to **O(log N)**. Almost no messenger has fully implemented MLS.

---

## Your Core Idea — Technical Deep Dive

> Use blockchain as the core of message exchange. Store encrypted messages anyone can upload and anyone can read, but only the recipient can decrypt. This makes messaging very hard to trace.

This is architecturally called a **Public Bulletin Board Model**.

### How it works
1. User generates a keypair
2. Alice encrypts a message with Bob's public key (e.g. using Signal Protocol / NaCl box)
3. Alice posts the ciphertext as a transaction to a public blockchain
4. The recipient address is a hash of Bob's public key (or embedded in the ciphertext)
5. Bob polls the blockchain (anonymously, via Tor/onion routing) for transactions addressed to a hash of his key
6. Bob attempts to decrypt each candidate → only the one encrypted for him succeeds

### Why this is interesting
- No central server → nothing to subpoena
- Censorship-resistant by blockchain consensus
- Fully permissionless: anyone can post

### Real problems to confront

| Problem                       | Detail                                                                                                                                                                                             |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cost**                      | Ethereum gas fees can be $0.01–$10/message. Requires cheap L2 (Arbitrum, Polygon) or a dedicated chain                                                                                             |
| **Latency**                   | Ethereum: ~12s per block. Even Solana (~400ms) is slower than centralized alternatives                                                                                                             |
| **On-chain metadata**         | Even with encrypted content, the blockchain records: sender address, timestamp, message size, posting frequency — massive metadata leak                                                            |
| **Recipient polling privacy** | Bob polling the chain leaks *which* address he cares about. Requires **Private Information Retrieval (PIR)** — a cryptographic primitive for retrieving items without the server knowing which one |
| **Spam**                      | Permissionless posting = spam vector. Needs client-side proof-of-work or rate limiting                                                                                                             |

---

## Concrete Thesis Direction Options

### Option A — Comparative Analysis + Novel Architecture Design (Academic)
Formally define a unified threat model for E2EE chat applications. Apply it to Signal, Telegram, Session, and Briar. Design (but not fully implement) a new architecture: *"Blockchain-anchored E2EE with PIR-based retrieval and MLS group encryption."* Analyze theoretical security properties.
- **Contribution:** Formal comparison framework + architecture design

### Option B — Blockchain Message Bus PoC (Engineering-focused)
Implement a PoC of the core idea. Use a cheap blockchain (or IPFS — content-addressed, cheaper) as message store. Use the Signal Protocol (libsignal, open source) for E2E encryption. Route all blockchain interactions through Tor. Measure: latency, cost-per-message, storage overhead, metadata leakage.
- **Contribution:** First working implementation + empirical analysis of tradeoffs

### Option C — Dummy Traffic & Traffic Analysis Resistance (Research-focused)
Focus specifically on the traffic analysis problem (Session's listed future work). Design and implement a dummy traffic injection system (cover traffic) on top of Session's or a custom network. Measure how much cover traffic is needed to prevent timing correlation attacks and at what cost to bandwidth/latency.
- **Contribution:** Empirical data on the anonymity/latency tradeoff for decentralized messaging

---

## Recommended Direction

**Hybrid of Option A + B:**

> *"A decentralized, censorship-resistant E2EE messaging architecture using a public blockchain as a permissionless message bus, with analysis of privacy-preserving retrieval mechanisms and comparison against the current state of the art."*

### Deliverables
1. Rigorous comparison of 3–4 existing systems on a defined **threat model matrix**
2. Formal description of the proposed architecture addressing their gaps
3. Working PoC: message posting + retrieval with E2E encryption and onion-routed polling
4. Honest analysis of what is solved and what is not (cost, real-time latency)

### The key distinction you can own
> Session uses blockchain to make malicious node behavior *expensive*.
> Your idea flips the model: blockchain makes the message bus itself *sovereign*, eliminating the concept of a node that can be coerced at all.

### On the backdoor question
If encryption happens client-side with auditable open-source code, and infrastructure is a public blockchain no one controls, the only possible backdoor location is **the client application itself** — a much smaller and more auditable attack surface than any centralized or federated server.

---

## Key Technologies to Explore

- **libsignal** — open-source Signal Protocol library (bindings for JS, Python, Rust, Java)
- **CRYSTALS-Kyber / Dilithium** — NIST post-quantum standards
- **MLS (RFC 9420)** — scalable group E2EE
- **Private Information Retrieval (PIR)** — anonymous database retrieval
- **IPFS / Filecoin** — content-addressed decentralized storage (cheaper alternative to blockchain for payload)
- **Arbitrum / Polygon** — cheap Ethereum L2 for on-chain anchoring
- **Tor / Lokinet** — network-layer anonymity for polling

---

## Bibliography Seeds

- Session paper: https://arxiv.org/pdf/2002.04609
- Signal Protocol docs: https://signal.org/docs/
- MLS RFC 9420: https://datatracker.ietf.org/doc/rfc9420/
- NIST PQC: https://csrc.nist.gov/projects/post-quantum-cryptography
- Briar: https://briarproject.org
- MTProto: https://core.telegram.org/mtproto


---

## Deep Dive — Public Bulletin Board Model: Implementation Details

> From technical session on March 18, 2026.

---

### Anti-DDoS Without Economic Incentives — Hashcash PoW

The key distinction: **Bitcoin PoW** rewards miners with coins (requires external incentive). **Hashcash PoW** makes the *sender* pay in CPU time — no reward, no miner, no monetary system needed.

```
find nonce such that:
  SHA256(nonce ‖ message ‖ timestamp ‖ recipient_pk_hash) starts with N leading zeros
```

- At N=20 bits (~1M hashes): legitimate user solves in ~100ms
- An attacker flooding 100k messages/sec needs 100k × 1M hashes/sec — infeasible without massive botnet
- Nodes reject any message without a valid nonce — enforced at the gossip/relay layer

**Additional DDoS layers:**
- **Message TTL** — every message expires after X blocks, nodes prune expired payloads → kills storage bloat attacks
- **Rate limiting per identity** — consensus rule: one keypair can post at most Y messages per time window. Creating new keypairs doesn't help — each needs its own PoW per message (linear cost scaling for Sybil attacks)
- **Message size cap** — hard limit e.g. 512 bytes on-chain. Larger payloads → IPFS with on-chain CID anchor only

---

### Node Incentive Model (No Money Required)

Three options, recommended combination is **B + C**:

**Option A — Altruistic participation (Tor relay model)**
People run nodes because they believe in the mission. Works for small privacy-focused communities. Fragile at scale. Honest to document as a limitation.

**Option B — Reciprocal resource model (most elegant)**
- To post messages, you must also relay messages for others
- Accumulate "relay credits" proportional to uptime + storage contributed
- Credits are non-transferable, non-monetary, reset on keypair change (Sybil-resistant)
- Like a BitTorrent ratio — you upload to download
- No external value, no regulatory surface

**Option C — Proof of Authority bootstrap (pragmatic for TFG)**
- Small set of known trusted bootstrap nodes run consensus
- Anyone can join as relay/storage node
- Honest about trust assumptions, eliminates incentive problem for prototype phase
- Document as "federated bootstrap, progressively decentralizable"

**Recommended: B + C** — PoA for consensus (simple, auditable), reciprocal credits for participation. Build and test it; thesis contribution is the architecture + empirical analysis, not solving the unsolved incentive problem from scratch.

---

### Custom Blockchain Design — Minimal Block Structure

```
Block {
  block_height:    u64
  prev_block_hash: [u8; 32]
  timestamp:       u64
  validator_sig:   Signature        // PoA: signed by this round's validator
  messages:        Vec<MessagePost>
}

MessagePost {
  recipient_pk_hash: [u8; 32]    // hash of recipient's public key — NO sender field
  payload_cid:       CID         // IPFS CID (ciphertext lives off-chain, cheaper)
  // OR payload:     [u8; 512]   // small messages can be fully on-chain, padded to fixed size
  pow_nonce:         u64         // Hashcash nonce
  pow_timestamp:     u64         // prevent nonce reuse
  expiry_block:      u64         // TTL — nodes prune after this
}
```

A global observer sees only: *someone posted a message to some key hash, expiring at some block*. No sender. No plaintext. No identity.

**Advantages of a custom chain over Ethereum/Solana:**
- Prune expired message payloads (existing chains never delete anything)
- Design block timing to batch messages → all appear at the same timestamp → defeats timing analysis
- Enforce uniform message size → size analysis impossible
- Encourage one-time recipient addresses per conversation epoch

---

### Pruned Chain Architecture — Ephemeral by Design

> Key insight: this system tracks no persistent state. A message either got read or it expired. Nothing to reconstruct. This makes the chain architecturally a **synchronized rolling log**, not a traditional ledger.

**Two distinct storage layers:**

**1. Block headers — kept forever (trivial size)**
```
BlockHeader {
  block_height:    u64
  prev_header_hash: [u8; 32]
  merkle_root:     [u8; 32]   // hash of all message payloads in this block
  timestamp:       u64
  validator_sig:   Signature
}
```
Headers ~100 bytes each. 1 year at 1 block/30s ≈ 1M blocks ≈ 100MB. Preserves chain integrity and tamper-evidence without storing any content.

**2. Message payloads — pruned after TTL**
Nodes only store the last N blocks of actual encrypted payloads. Storage is bounded and predictable:

```
max_storage = TTL_blocks × avg_messages_per_block × padded_message_size
            = 1000 blocks × 100 messages × 512 bytes
            ≈ 50 MB
```
A full node can run on a Raspberry Pi.

**Privacy by seizure:** if a node is seized, it has no historical messages — nothing to hand over. Ephemeral storage is a privacy property, not just an optimization.

**No archive node problem:** Unlike Ethereum (archive nodes = hundreds of TBs), all nodes in this system are lightweight by design. Essential for the reciprocal participation model — everyone can be a full node.

**TTL design tradeoff:**
| TTL | Storage | Privacy | Availability |
|---|---|---|---|
| 24h | Minimal | Strongest | Must be online daily |
| 7 days | Low | Strong | Flexible |
| 30 days | Moderate | Good | Convenient |

**Optional personal archive:** users can optionally keep their own received messages locally after decryption, re-encrypted with a personal key. Fully client-side, their choice, not exposed to the network.

---

### Honest Tradeoff Table

| Property | This system | Signal | Session |
|---|---|---|---|
| Censorship resistance | ✅ No central server | ❌ Centralized | 🟡 Decentralized nodes |
| Cost to post | CPU (Hashcash PoW) | Free | Free |
| Sender anonymity | ✅ No sender field on-chain | ❌ Registered user | ✅ No phone# |
| Timing metadata | 🟡 Batched blocks (configurable) | ❌ Immediate delivery | 🟡 Onion routed |
| Perfect Forward Secrecy | Depends on key rotation design | ✅ Double Ratchet | ❌ Stateless |
| Incentive model | Reciprocal credits / PoA | Nonprofit org | Token staking |
| Node storage requirement | ~50MB (rolling window) | N/A (centralized) | Ephemeral swarm |
| Scalability | 🔴 Bounded by block throughput | ✅ High | 🟡 Moderate |
| Privacy under node seizure | ✅ Payloads pruned | ❌ Server has metadata | 🟡 Ephemeral swarm |

The scalability row is the honest weak point — document it rigorously. This is what makes the thesis academically credible.


---

## Key Paper — Fair MPC from Public Bulletin Boards (2017)

> Choudhuri, A.R., Green, M., Jain, A., Kaptchuk, G., Miers, I. (2017). *Fairness in an Unfair World: Fair Multiparty Computation from public Bulletin Boards.* Johns Hopkins University. https://eprint.iacr.org/2017/1091.pdf

### What the paper solves
Secure Multiparty Computation (MPC) allows mutually distrusting parties to jointly compute a function on private inputs. **Fairness** means: either all parties learn the output, or nobody does. Cleve (1986) proved this impossible in the standard model with a dishonest majority. This paper achieves complete fairness by introducing a **Public Bulletin Board** as an additional primitive.

### The Bulletin Board model (formally defined)
The board supports three operations:
- `post(x)` → returns authentication tag `(σ, t)`, publicly visible
- `getContent(t)` → returns `(σ, x)` stored at counter `t`
- `getCurrentCounter` → returns current index

Security requirements: contents cannot be erased, proofs of posting cannot be forged. A blockchain is a natural implementation.

### How they achieve fairness — core protocol
1. Parties run an MPC that outputs a **witness-encrypted ciphertext** of the result instead of the result itself
2. The ciphertext can only be decrypted if a **release token α** is posted to the bulletin board
3. Parties exchange secret shares of α — if anyone posts α to decrypt the result, it becomes public and everyone can use it
4. If nobody posts α → nobody gets the output → **fairness guaranteed**

### Two constructions
- **Witness Encryption** — theoretical feasibility result; relies on multilinear maps (currently inefficient)
- **Intel SGX secure hardware** — practical implementation; the enclave acts as conditional decryptor, verifying the blockchain proof before releasing output. Implemented with **Bitcoin as bulletin board** + **SPDZ MPC framework**. SGX overhead: ~1ms

### TTL / counter window trick (directly applicable)
They parameterize the protocol with a time window `[T, T+Δt]` during which the release token must be posted. This bounds the witness set to `Δt+1` witnesses (polynomial), which is what makes the cryptographic proofs work. **This maps directly to the message TTL/expiry mechanism** in the bulletin board message bus architecture — and it's formally proven, giving academic grounding for that design choice.

### What this paper does NOT address (your gap)
Their system has no sender anonymity requirement — participants are known to each other by design. The bulletin board is used for fairness enforcement, not for private anonymous communication. **Your TFG fills exactly this gap**: applying the bulletin board primitive to a use case where sender/receiver anonymity is the primary goal, layering E2E encryption and onion routing on top of the same infrastructure they formalize.

### What to cite from this paper in your thesis

| Their contribution | How you use it |
|---|---|
| Formal bulletin board definition (`post`, `getContent`, `getCurrentCounter`) | Cite as the formal interface your chain implements |
| Blockchain as bulletin board instantiation (Bitcoin, Ethereum PoS) | Justify using a custom chain as a valid bulletin board |
| TTL / counter window bounding witness set | Academic grounding for message expiry design |
| PoW bulletin board security analysis | Grounding for Hashcash anti-spam mechanism |
| Privacy under seizure (pruned payloads) | Their model assumes append-only; your pruned design is strictly stronger |

### Key distinction
> Session uses blockchain to make malicious node behavior *expensive*. This paper uses blockchain to make fairness *enforceable*. Your TFG uses blockchain to make the message bus itself *sovereign and anonymous* — a third, unexplored application of the same primitive.


---

## Key Paper — Fairness in an Unfair World (Choudhuri et al., 2017)

> Choudhuri, A. R., Green, M., Jain, A., Kaptchuk, G., & Miers, I. (2017). *Fairness in an Unfair World: Fair Multiparty Computation from Public Bulletin Boards*. Johns Hopkins University. https://eprint.iacr.org/2017/1091.pdf

---

### What the paper solves

The paper addresses **Fair Multiparty Computation (Fair MPC)**: how can mutually distrusting parties jointly compute a function such that either **all parties get the result or none do** — with no party able to abort after learning the output privately?

This is called fairness, and it was proven impossible in the standard model when more than half the participants are dishonest (Cleve, 1986). This paper circumvents that impossibility using a **Public Bulletin Board** — a public append-only ledger where anyone can post, anyone can read, and nothing can be erased or forged.

**The bulletin board is implemented via blockchain.** The paper uses Bitcoin (PoW) and Ethereum (PoS) as concrete instantiations, and formally analyzes the security properties each provides.

---

### How their protocol works

**Phase 1 — Locked output via Witness Encryption**
Parties run an unfair MPC, but instead of outputting the result directly, they compute a *witness-encrypted ciphertext* of the result. This ciphertext can only be decrypted if a specific **release token α** is posted to the bulletin board.

**Phase 2 — Release token exchange**
Each party holds a secret share of α. They exchange shares. Any party with all shares can reconstruct α, post it to the board, and decrypt.

**Phase 3 — Fairness guarantee**
If a cheating party aborts but wants to decrypt, it *must post α publicly* — which immediately gives the honest party access too. If nobody posts, nobody decrypts. Either way: complete fairness.

**Key mechanism — the counter window `[T, T+Δt]`**
The protocol uses a bulletin board counter to create a bounded time window during which the release token must be posted. This limits the witness set to a polynomial number, which is what makes the scheme cryptographically secure.

---

### Two constructions

**Construction 1 — Witness Encryption (theoretical)**
Encrypts the MPC output under an NP statement. Only a party with a valid witness (proof of posting α) can decrypt. Currently inefficient due to reliance on multilinear maps — a feasibility result rather than a practical deployment.

**Construction 2 — Intel SGX secure hardware (practical)**
Replaces Witness Encryption with a trusted hardware enclave (Intel SGX). The enclave conditionally decrypts only upon receiving a valid proof that α was posted to the bulletin board. Implemented with **Bitcoin as the bulletin board** and **SPDZ-2 as the MPC framework**. SGX enclave overhead: ~1ms for initialization, ~39ms for decryption — essentially free.

---

### Formal bulletin board model (directly reusable)

The paper formalizes the bulletin board as three operations — directly applicable to your chain design:

```
BB(getCurrentCounter)          → t
BB(post, x)                    → (σ, t)   // authentication tag + counter position
BB(getContent, t)              → (σ, x)   // retrieve posted string and its tag
```

Security requirements: tags are unforgeable, content is publicly accessible after posting, entries are assigned a monotonically increasing sequence number.

---

### Direct relevance to this TFG

| Paper element | Maps to TFG |
|---|---|
| Bulletin board `post` / `getContent` | Your `MessagePost` interface on the custom chain |
| Counter window `[T, T+Δt]` | Your message **TTL / expiry_block** mechanism |
| PoW bulletin board security analysis | Academic grounding for **Hashcash anti-DDoS** |
| Release token posted publicly to enable decryption | Inverted in your design: ciphertext posted publicly, only recipient can decrypt with their private key |
| Privacy under node seizure | Not addressed in the paper — **this is the gap your TFG fills** |

### The key architectural difference

The paper's system has **no anonymity requirement** — participants are known to each other, and the bulletin board proves *who posted what* via authentication tags. Your system **inverts this**: no sender identity is recorded, only the recipient's key hash appears on-chain, and the board proves only that *something was posted*, not by whom.

> Their bulletin board enforces fairness between known parties.  
> Your bulletin board enforces anonymity between unknown parties.

This distinction is what makes your contribution novel relative to this paper, and you can cite it directly as the formal foundation for the bulletin board primitive while documenting this divergence.

### What to cite from this paper in the thesis

- The formal bulletin board definition (Section 4) → use as basis for your own chain interface specification
- The PoW security analysis (Section 7) → cite when justifying Hashcash difficulty and the cost of forging a posting proof  
- The counter window mechanism → cite when formalizing your TTL / expiry design
- The Bitcoin implementation (Section 8) → cite as prior art showing blockchain-as-bulletin-board is practically feasible, then explain why your custom chain is needed for the privacy use case

