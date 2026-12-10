# xat: end-to-end encrypted chat over a decentralised bulletin board

Bachelor's thesis (TFG). `xat` is a one-to-one text chat for iOS with no accounts and no
central message server. Two people pair by handing each other a short secret (an *invite*),
and their messages travel as ciphertext through a *public bulletin board*: a DAG of
proof-of-work notes that is copied by every phone and replicated between public nodes.

> Research/student software. **Not audited.** Do not use it for real secrets.

```
  iPhone A  ──outbound HTTPS──►  public node ◄──replicate──►  public node  ◄──outbound HTTPS──  iPhone B
```

- **Phones talk only to public nodes.** They never connect to each other.
- **Every iPhone is a full DAG peer for the data:** it keeps its own copy of the board,
  mines its own notes and validates every note it receives. It is not a peer on the
  network: nothing can connect to it.
- **No single bootstrap.** The app starts from its *seed* nodes, learns every other node
  from them (`/register`), remembers them, and keeps working while any one of them is
  alive. About every 2.5 s it compares inventories with each reachable node.
- **Message states.** *Pending* (clock with arrow): the note is on this phone only. Check
  mark: at least one node holds it (not a read receipt). Nothing has to be retried by hand
  when no node is reachable.
- **End to end:** Double Ratchet with header encryption, per-message board addresses and
  Padmé padding, written in C.

## Repository layout

| Path | Contents |
|---|---|
| [`E2EE/libe2ee/`](E2EE/libe2ee/README.md) | C library: ratchet and DAG. Linked into the app as the local Swift package `E2EECore`. |
| `xat/` | SwiftUI app (`xat/xat`), unit tests (`xat/xatTests`), end-to-end test (`xat/xatUITests`, `xat/scripts`). |
| [`E2EE/dag/`](E2EE/dag/README.md) | Public node in Python (Flask). |
| `E2EE/fingerprinting/` | Padmé reference and the TLS-fingerprint HTTP client the node uses. |
| `E2EE/run_node.sh`, `E2EE/requirements.txt` | Start a node and its dependencies. |
| [`docs/security-guidance/`](docs/security-guidance/README.md) | Security Guidance (LaTeX): architecture, threat model, known weaknesses, evidence. |

## Prerequisites

- macOS with Xcode 26.3 and an iOS 26.3 simulator runtime. The app targets iOS 18.0 or
  later; only iOS 26.3 has been exercised.
- Python 3.9 or later for the node. `run_node.sh` creates `E2EE/.venv` and installs the
  requirements on its first run (this needs network access).
- No other dependencies: the Swift package is local and vendors Monocypher.

## 1. Run the node

The app's default seed is `https://localhost:18000`:

```sh
cd E2EE
PORT=18000 ./run_node.sh --public-addr localhost:18000
```

A network of three nodes, one terminal each, adds:

```sh
PORT=18001 ./run_node.sh --public-addr localhost:18001 -b localhost:18000
PORT=18002 ./run_node.sh --public-addr localhost:18002 -b localhost:18000
```

- `-b host:port` joins an existing network.
- `--public-addr host:port` is the address the node **advertises** to nodes and phones, so
  they must be able to reach it. The default is `localhost:<port>`, which only works on
  the same Mac.
- Check a node with `curl -k https://localhost:18000/getnotesjson` (or `/peers`).
- The board is kept in memory: a restarted node is empty until other nodes or phones give
  the notes back.
- On a server: open the TCP port (behind NAT, forward it and advertise the outside
  address) and put two or more nodes in the app's seed list. **Not yet tested on the
  internet:** the node only generates self-signed certificates, which the app accepts when
  they match the pin, but iOS App Transport Security may still reject one on a public host
  name.

### Node pins

The app holds every node to one TLS key, identified by its **pin**
(`base64(SHA-256(SubjectPublicKeyInfo))`, 44 characters). A node creates the key on its
first start, in `E2EE/dag/.node_identity/<port>/`, and prints the pin on every start:

```
Node pin_sha256: 0g6VvQGraCXnmKW+sJKJM73NueRsoWvb5HkqWNaak4k=      <- yours will differ
```

To pin a seed from the start, enter `https://host:port` and paste that value in the app
(**Settings** → **Network & peers** → **Add a seed**). A pin typed this way is enforced from
the first connection. Without it the app trusts the key it sees on first contact, or, for a
node it learned from another node, the pin that node advertised. If a node later presents a
different key the app shows *Pin mismatch*, sends it nothing and keeps the old pin until
you remove the node. Back up the identity directory: deleting it changes the pin.

## 2. Run the app on two simulators

In Xcode: open `xat/xat.xcodeproj`, select the **xat** scheme, run on *iPhone 17*, then
choose *iPhone 17 Pro* and run again. Or from the command line:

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

The default seed works in the simulator once the node on port 18000 is running.

### On a real iPhone (not tested on hardware)

1. Put the Mac and the iPhone on the same network and find the Mac's address:
   `ipconfig getifaddr en0` (for example `192.168.1.20`).
2. Start the node advertising it:
   `PORT=18000 ./run_node.sh --public-addr 192.168.1.20:18000`.
3. In Xcode, target **xat** → *Signing & Capabilities*, select your team (and change the
   bundle identifier if you are not in the project's team), enable *Developer Mode* on the
   phone and run.
4. In the app, add `https://192.168.1.20:18000` with the node's pin and remove the
   `localhost` seed. Allow **local network** access when iOS asks: it is needed to reach a
   node on your own network.

## 3. Pair two devices

1. On **A**: **+** → **Create invite**, give the contact a nickname, tap **Create invite**.
   A QR code and a 172-character text appear.
2. Move the invite to **B** over a private channel:
   - simulators: tap **Copy** on A, then
     `xcrun simctl pbpaste "iPhone 17" | xcrun simctl pbcopy "iPhone 17 Pro"`
     (a simulator has no camera);
   - real iPhones: **Scan QR** on B, or Copy/Share the text and paste it.
3. On B: **+** → **Join with invite** → **Paste** (or scan) → **Join**.
4. B sends an invisible "hello". When both show *Secure session established*, either side
   can write.

The invite contains the session's initial secrets in the clear: anyone who sees it can
join in B's place or intercept the pairing. Use each invite once.

**Settings → Network & peers** shows the seeds, the learned nodes with their state and
pin, and this phone's node ID.

## Tests

```sh
# C library: unit tests, the same under AddressSanitizer + UBSan, and C <-> Python DAG interop.
cd E2EE/libe2ee && make test && make test-asan && make dag-interop

# Node: replication and peer exchange (4 ports); identity and pins (5 ports).
cd E2EE
.venv/bin/python dag/tests/replication_test.py --base-port 18300
.venv/bin/python dag/tests/identity_test.py --base-port 18400

# App unit tests.
xcodebuild test -project xat/xat.xcodeproj -scheme xat \
  -destination 'platform=iOS Simulator,name=iPhone 17'

# End to end: three real nodes (ports 18000-18002 must be free), two simulators, the real UI.
# Removes the xat app, with its chats and settings, from both simulators.
xat/scripts/e2e_p2p.sh                       # evidence in xat/build/e2e_p2p/
```

The end-to-end test pairs the two apps and exchanges messages, kills the seed node, kills
every node (messages stay pending), restarts one empty node (the phones refill it), and
relaunches an app; it checks that the nodes only ever hold ciphertext.

If `xcodebuild` can't find a simulator by name, list them with
`xcrun simctl list devices available` and use `-destination 'platform=iOS Simulator,id=<UDID>'`.
If it reports that it cannot find `e2ee_dag_…`, clean the build folder.

## Security

Read the [Security Guidance](docs/security-guidance/README.md) before relying on any
property: it lists the known weaknesses (W-01 to W-17). The most important ones:

- The note address is not authenticated, so anyone who can post notes can permanently
  desynchronise one direction of a chat (W-01).
- The invite is the only authentication: there are no identity keys or safety numbers (W-02,
  W-03).
- Pins taken on first contact are only as good as that contact (W-04).
- Nodes learn each phone's IP address, a persistent node ID and which notes it uploads
  (W-05), and the node API is open to anyone (W-09).

Phones as direct network peers (without public nodes) is future work: iOS suspends
background apps and mobile networks hide phones behind NAT. The guidance discusses the
options.
