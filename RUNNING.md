# Running the project

An iOS chat app (`xat/`) that exchanges end-to-end encrypted messages over a
peer-to-peer bulletin board: a DAG of proof-of-work notes. The app's crypto and DAG are
the C library in `E2EE/libe2ee/`, linked as a local Swift package (product `E2EECore`);
the public nodes are the Python program in `E2EE/dag/`.

> Research/student software. Not audited.

## How messages travel

```
  iPhone A  ──outbound HTTPS──►  public node ◄──replicate──► public node ◄──outbound──  iPhone B
     ▲                                                                                    ▲
     └──────────────────── same LAN: Bonjour _xat._tcp, direct TCP ──────────────────────┘
```

- **Every phone is a full peer.** It keeps its own copy of the board, mines its own notes
  and validates every note it receives. Sending writes to the phone's own board; the chat
  reads from it too.
- **Message states:** *Pending* (clock with arrow) means the note is on this phone only;
  the check mark means at least one node or nearby phone holds it. Nothing needs to be
  retried by hand when the network is down.
- **Public nodes** are always on and replicate each other. Phones only dial out (NAT, iOS
  suspension): about every 2.5 s they compare inventories with each reachable node, push
  what it lacks and pull what they lack. Nodes never connect to phones.
- **No single bootstrap.** The app starts from its *seed* nodes, learns every other node
  through `/register` (peer exchange), remembers them, and keeps working while any one
  node is alive. A dead node is retried with exponential backoff (at most every 30 s) and
  never delays the others.
- **Same LAN:** phones also find each other with Bonjour and gossip directly, so chats
  keep working with every public node down. They also tell each other which nodes they
  know.
- NAT hole punching (direct phone-to-phone over the internet) is not implemented.

## Prerequisites

- macOS with Xcode 26.3 and an iOS 26.3 simulator runtime. The app targets iOS 18.0 or later.
- Python 3.9 or later for the node. `run_node.sh` creates `E2EE/.venv` and installs the
  requirements on its first run (this needs network access).
- No other dependencies: the Swift package is local and vendors Monocypher.

## 1. Start one or more nodes

```sh
cd E2EE
./run_node.sh                 # https://localhost:8000, listens on all interfaces
```

The app's default seed is `https://localhost:18000`. A local network of three nodes, as
the end-to-end test uses it (one terminal each):

```sh
cd E2EE
PORT=18000 ./run_node.sh --public-addr localhost:18000
PORT=18001 ./run_node.sh --public-addr localhost:18001 -b localhost:18000
PORT=18002 ./run_node.sh --public-addr localhost:18002 -b localhost:18000
```

`-b host:port` joins an existing network. `--public-addr host:port` is the address the
node **advertises** to other nodes and to phones, so it must be reachable by them. The
default is `localhost:<port>`, which only works on the same Mac.

Check a node with `curl -k https://localhost:18000/getnotesjson` and
`curl -k https://localhost:18000/peers`. The certificate is self-signed; its key is created
on the first start and reused (see [Node pins](#node-pins)). The board is kept in memory: a
restarted node is empty until other nodes or phones give the notes back. See
`E2EE/dag/README.md` for the API. `./run_node.sh --http` is for `curl` debugging only: the
app accepts `https` URLs only.

### Node pins

The app holds every node to one TLS key, identified by its **pin**:
`base64(SHA-256(SubjectPublicKeyInfo))`, 44 characters. A node prints it at startup:

```
Node identity: cert /…/E2EE/dag/.node_identity/18000/cert.pem
Node pin_sha256: 0g6VvQGraCXnmKW+sJKJM73NueRsoWvb5HkqWNaak4k=      <- yours will differ
Serving on https://0.0.0.0:18000 as localhost:18000
```

To read it again later:

```sh
curl -ks https://localhost:18000/identity          # only as trustworthy as the network path
openssl x509 -in E2EE/dag/.node_identity/18000/cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

**Pasting it with a seed.** Copy the value after `pin_sha256:` from the node's own terminal
(or send it over another channel you trust). In the app: **Settings** → **Network & peers**
→ **Add a seed**: enter `https://host:port`, paste the value into **Pin (optional)** and tap
**Add seed node**. On a simulator, `printf '%s' '<pin>' | xcrun simctl pbcopy booted` puts it
on the pasteboard. The default seed is already listed: to pin it by hand, add its address
again with the pin before the app has reached it, or swipe it away first and add it again.

Where a pin comes from, and what each row on that screen shows:

| Source | When | Shown as |
|---|---|---|
| Typed with the seed | enforced from the first connection | *entered by you* |
| Another node's `/register` | learned nodes only (never seeds) with no pin yet; checked on first connection | *from a peer* |
| Trust on first use | no pin: the app asks `/identity`, checks it is the key presented, stores it | *from first contact* |

- **TOFU pending**: not yet verified on a connection. **Pinned**: the node has presented
  that key.
- **Pin mismatch** (red): the node presented another key. The app sends it nothing and never
  replaces the pin by itself, whatever other nodes advertise. It keeps retrying, so the
  warning clears if the right key comes back. If the key change is legitimate, tap **Remove
  node and pin** (or swipe the row). A seed then has to be added again. A learned node
  reappears when a peer next mentions it, with that peer's pin or by first use.
- A pin typed wrongly, or learned but never verified, can be corrected by adding the seed
  again with the right pin. A verified pin cannot: remove the node first.
- Removing a seed, including with **Use only the default**, removes its pin.
- A node keeps its key in `E2EE/dag/.node_identity/<port>/` (or `--identity-dir`). Back it
  up: deleting it, or moving the node to another port without it, changes the pin and every
  phone that knew the node will refuse it.

### Nodes on internet servers

```sh
# server 1 (the first seed)
PORT=8000 ./run_node.sh --public-addr node1.example.org:8000
# server 2, 3, …
PORT=8000 ./run_node.sh --public-addr node2.example.org:8000 -b node1.example.org:8000
```

Open the TCP port in the firewall (behind NAT, forward it and advertise the outside
address). Every node needs its own correct `--public-addr`. Put two or more of them in
the app's seed list so that a first launch doesn't depend on one server.

**Not yet tested on the internet.** The node can only generate a self-signed certificate.
The app accepts it if it matches the node's pin, but iOS App Transport Security may still
reject a self-signed certificate on a public host name; that has not been tried. Give each
seed its pin when adding it, so that the first contact is not taken on trust.

## 2. Run the app on two simulators

1. Open `xat/xat.xcodeproj` in Xcode and select the **xat** scheme.
2. Choose a simulator (for example *iPhone 17*) and press Run.
3. Choose a second one (*iPhone 17 Pro*) and press Run again. The app stays installed
   on the first; if Xcode stopped it, open it again from that simulator's home screen.

The default seed, `https://localhost:18000`, works in the simulator once that node is
running. Without any node, two simulators still reach each other over the LAN.

From the command line:

```sh
xcodebuild -project xat/xat.xcodeproj -scheme xat \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath /tmp/xat-dd build
APP=/tmp/xat-dd/Build/Products/Debug-iphonesimulator/xat.app
for SIM in "iPhone 17" "iPhone 17 Pro"; do
  xcrun simctl boot "$SIM"
  xcrun simctl install "$SIM" "$APP"
  xcrun simctl launch "$SIM" kalokagathia.xat
done
open -a Simulator
```

## 3. Pair two devices

1. On device **A**: **+** → **Create invite**, give the contact a nickname, tap
   **Create invite**. A QR code and a 172-character text appear.
2. Move the invite to device **B** over a private channel:
   - Simulators: tap **Copy** on A, then run
     `xcrun simctl pbpaste "iPhone 17" | xcrun simctl pbcopy "iPhone 17 Pro"`.
     (The simulator has no camera, so there is no QR scanner there.)
   - Real iPhones: **Scan QR** on B, or Copy/Share the text and paste it.
3. On B: **+** → **Join with invite** → **Paste** (or scan) → **Join**.
4. B sends an invisible "hello" automatically. When both show *Secure session
   established*, either side can write. Until then A cannot send: the ratchet needs
   the joiner's first message.

The invite contains the session's initial secrets in the clear. Anyone who sees it can
read the conversation or join in B's place. Use each invite once.

**Settings → Network & peers** shows the seeds (add them, swipe to remove), the learned
nodes with their last success and failure count (swipe to forget), each node's pin and its
state (see [Node pins](#node-pins)), the phones connected over the LAN and how they were
found, and this phone's node ID and LAN address.

## 4. Run on a real iPhone

1. Put the Mac and the iPhone on the same network and find the Mac's address:
   `ipconfig getifaddr en0` (for example `192.168.1.20`).
2. Start the node advertising that address:
   `PORT=18000 ./run_node.sh --public-addr 192.168.1.20:18000` (additional nodes the same
   way, with `-b 192.168.1.20:18000`). If the macOS firewall asks, allow incoming
   connections for Python.
3. Signing: in Xcode, target **xat** → *Signing & Capabilities*, select your team. If
   you are not a member of the team set in the project, also change the bundle
   identifier (`kalokagathia.xat`) to a unique one.
4. Connect the iPhone, enable *Developer Mode* (Settings → Privacy & Security), select
   it as the run destination and press Run. With a free account, also trust the
   developer profile under Settings → General → VPN & Device Management.
5. In the app: **Settings** (gear) → **Network & peers** → add
   `https://192.168.1.20:18000` with the node's [pin](#node-pins), and remove the
   `localhost` seed. Allow **local network**
   access when iOS asks (if you declined: Settings → Privacy & Security → Local Network).

Phones don't need the same node: any nodes of the same network will do. Some guest and
campus networks isolate clients from each other or block Bonjour; use a home network or
a personal hotspot.

## LAN behaviour

- While the app is in the foreground it advertises `_xat._tcp` (service name = its node
  ID), browses for it, and keeps one TCP connection per phone found. It also dials phones
  whose LAN address a node reported, if that address is on its own subnet.
- Messages are length-prefixed JSON: `hello{node_id}`, `inv{hashes}`,
  `getnotes{hashes}`, `notes{notes}`, `peers{nodes}`; at most 200 notes and 4 MiB each.
  New local notes are pushed at once; the receiver's `inv` is the acknowledgement.
  Inventories are repeated every 10 s.
- Phones bridge: a note received from a node is announced to LAN peers and vice versa,
  so a phone without internet can reach the network through a neighbour.
- When the app goes to the background, networking stops. iOS suspends it: nothing is
  received until it is opened again.

## 5. Tests

```sh
# App unit tests: C crypto and DAG through the Swift wrappers, node sync and peer
# directory (mock transport), LAN codec and exchange, a real two-service LAN test,
# the chat store (pairing, pending/sent, relaunch, migration).
xcodebuild test -project xat/xat.xcodeproj -scheme xat \
  -destination 'platform=iOS Simulator,name=iPhone 17'

# End to end: three real nodes (18000-18002, which must be free), two simulators, the
# real UI. Pairs, exchanges messages, kills the seed, kills every node (LAN only),
# restarts one node, relaunches an app offline; checks that nodes hold only ciphertext.
# Removes the xat app, its chats and settings from both simulators.
# It also sends the app to the background and back while only the LAN is left.
xat/scripts/e2e_p2p.sh                       # evidence in xat/build/e2e_p2p/
SIM_A="iPhone Air" SIM_B="iPhone 16e" xat/scripts/e2e_p2p.sh /some/output/dir

# Node: replication, peer exchange, phone registration.
cd E2EE && .venv/bin/python dag/tests/replication_test.py --base-port 18100

# C library and C <-> Python interoperability.
cd E2EE/libe2ee && make test && make interop && make dag-interop
```

If `xcodebuild` can't find a simulator by name, list them with
`xcrun simctl list devices available` and use `-destination 'platform=iOS Simulator,id=<UDID>'`.
If it reports that it cannot find `e2ee_dag_…`, a cached `E2EECore` module is stale:
clean the build folder.

The end-to-end test lives in the `xatUITests` target (scheme **xatE2E**) and is skipped
unless the script runs it.

A Release build for devices, without signing:

```sh
xcodebuild -project xat/xat.xcodeproj -scheme xat -configuration Release \
  -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

## Updating from the single-node version

Chats are kept; no reinstall is needed. A saved custom node URL becomes the only seed
(otherwise the new default seed applies), and messages that had failed to send are put
on the board automatically.

## Known limitations

The full analysis, with identifiers W-01 to W-17, is in the Security Guidance
(`docs/security-guidance/`). Where it differs from other parts of this file, the guidance
is the checked version.

**Transport and nodes (development only)**
- Node keys are [pinned](#node-pins), but a pin taken on **first use** is only as good as
  that first connection: an attacker already in the middle then gets their own key pinned.
  A pin learned from a peer is only as good as that peer, and a malicious node can also
  advertise a wrong pin for a learned node the app has not reached yet, which then shows a mismatch
  until removed (and again if the same peer teaches it again). Only pins typed in from a
  trusted channel avoid this. Such an attacker sees addresses and traffic timing and can
  drop notes or claim to hold them; message contents stay end-to-end encrypted.
- Pins are kept in `UserDefaults` with the node list, not protected against someone who can
  modify the app's files. A node whose key changes legitimately has to be removed by hand
  on every phone; there is no key rotation or revocation.
- The LAN link between phones is **not** covered by pinning: it is plain, unauthenticated
  TCP. Phones accept node addresses from it, never pins.
- Nodes and LAN peers are unauthenticated. Anyone can post notes (paying a small proof of
  work: 3 hex zeros), register fake peers, or advertise nodes that the app will then
  contact (loopback addresses from remote sources are ignored; at most 64 learned nodes
  are kept, and pinned ones and ones that worked are dropped last). A hostile LAN device can disturb or
  occupy the LAN connections.
- The check mark means *a peer says it has the note*, not that the contact received it.
- The node API, including its debug endpoints, is open to anyone; `/peers` shows the ID and
  LAN address of every registered phone. Requests between nodes don't verify certificates:
  the pin is checked on a separate connection at first contact and every 60 s.
- The app considers only the first 100,000 hashes of a node's inventory and does not limit
  the size of a node's answers.
- The default seed `https://localhost:18000` is also compiled into Release builds.
- Nodes are in-memory processes without rate limits. If every node and phone holding a
  note loses it before the contact reads it, that direction of the chat stops working.
  Phones keep their boards, so this now needs all of them to lose it.
- No NAT hole punching: two phones on different networks need at least one public node.
- No background sync or push notifications.

**Growth**
- The board is never pruned: every phone stores every note of the network, rewrites the
  whole file after changes, and scans it to find a chat's next note. Inventories list
  every hash. Fine for a prototype, not for a large network.

**Privacy (metadata)**
- Each install has a persistent random node ID, visible to nodes and to anyone on the
  LAN (it is the Bonjour name). Nodes learn the phone's IP and LAN address, and hand the
  LAN address and ID to other registered phones.
- LAN connections are plain TCP: observers see which ciphertext notes are exchanged and
  who announces a note first.

**Keys and storage**
- Chats (history, ratchet state, pending invite) and the board file are encrypted under a
  Secure Enclave P-256 key (ECDH, HKDF, AES-256-GCM), with iOS file protection and excluded
  from backups. This protects data at rest only: a running, unlocked app decrypts it. The
  optional Face ID / passcode gate is off by default. Not tested on a physical device.
- There is no rollback protection and no proof of who wrote a file; plaintext files of the
  earlier version are accepted until the first encrypted write of each kind; a damaged
  unencrypted board that was set aside (`dag.json.corrupt`) can stay in plain text. A lost
  key means lost chats.
- The display name, node ID, node list and pins stay in plain text in `UserDefaults`.
- Swift copies of secrets (`Data`, strings) are not reliably wiped, and the C library leaves
  a stack copy of the ratchet state after a successful decryption.
- The invite is copied to the general pasteboard without expiry; there is no app-switcher
  cover or app lock.
- Chats created with the earlier mock engine can't be restored: delete them and pair again.

**Device integrity and distribution**
- Debugger, jailbreak, injection and identity checks are deterrents that can be patched out.
  Release builds only warn; strict mode exists but is not enabled.
- App Attest is design-only (`docs/app-attest-design.md`): nothing detects a patched client.
- Release hardening strips symbols but does not obfuscate.

**Protocol**
- No identity keys or X3DH: possession of the invite is the only authentication.
- An invite can be accepted more than once. The inviter takes whichever first note it can
  decrypt; the other joiner still sees *Secure session established* and then silence.
- Someone holding only a copy of an invite cannot decrypt message bodies, but can open the
  headers of each side's first sending chain; someone who replaces it in transit can
  intercept the whole conversation.
- **The note address is not authenticated.** Anyone who copies a later genuine note to the
  address the receiver is watching can permanently desynchronise that direction
  (reproduced against the C library; not yet fixed).
- The address chain assumes notes are read in order (see `E2EE/libe2ee/README.md`).

**Python reference vs. C**
- The C library is wire-compatible with `E2EE/protocol/` (ratchet, addresses, padding,
  note JSON). The app does **not** interoperate with the Python middleware as a chat
  client: the app encrypts a JSON payload `{"type","text","ts"}` while the middleware
  encrypts the bare message string, and the Python code has no reader or writer for the
  129-byte invite.
