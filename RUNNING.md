# Running the project

An iOS chat app (`xat/`) that exchanges end-to-end encrypted messages through a
bulletin-board node (`E2EE/dag/`). The app's crypto is the C library in
`E2EE/libe2ee/`, linked as a local Swift package (product `E2EECore`).

> Research/student software. Not audited.

## Prerequisites

- macOS with Xcode 26.3 and an iOS 26.3 simulator runtime. The app targets iOS 26.2 or later.
- Python 3.9 or later for the node. `run_node.sh` creates `E2EE/.venv` and installs the
  requirements on its first run (this needs network access).
- No other dependencies: the Swift package is local and vendors Monocypher.

## 1. Start the node

```sh
cd E2EE
./run_node.sh                 # https://localhost:8000, listens on all interfaces
PORT=8001 ./run_node.sh       # another port
```

Check it with `curl -k https://localhost:8000/getnotesjson`. The certificate is
self-signed and regenerated at every start. The board is kept in memory, so restarting
the node empties it.

`./run_node.sh --http` is for `curl` debugging only: the app accepts `https` URLs only.

## 2. Run the app on two simulators

1. Open `xat/xat.xcodeproj` in Xcode and select the **xat** scheme.
2. Choose a simulator (for example *iPhone 17*) and press Run.
3. Choose a second one (*iPhone 17 Pro*) and press Run again. The app stays installed
   on the first; if Xcode stopped it, open it again from that simulator's home screen.

The default node URL, `https://localhost:8000`, works in the simulator.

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

A message that can't be posted shows **Not sent · Retry**. Retry re-posts the same
encrypted note, also after relaunching the app.

## 4. Run on a real iPhone

1. Put the Mac and the iPhone on the same network and find the Mac's address:
   `ipconfig getifaddr en0` (for example `192.168.1.20`).
2. Start the node. It already listens on `0.0.0.0`. If the macOS firewall asks, allow
   incoming connections for Python. Check from the iPhone's network that
   `https://192.168.1.20:8000/getnotesjson` loads (Safari will warn about the certificate).
3. Signing: in Xcode, target **xat** → *Signing & Capabilities*, select your team. If
   you are not a member of the team set in the project, also change the bundle
   identifier (`kalokagathia.xat`) to a unique one.
4. Connect the iPhone, enable *Developer Mode* (Settings → Privacy & Security), select
   it as the run destination and press Run. With a free account, also trust the
   developer profile under Settings → General → VPN & Device Management.
5. In the app: **Settings** (gear) → **Node URL** → `https://192.168.1.20:8000` → Save.
   Allow **local network** access when iOS asks (if you declined:
   Settings → Privacy & Security → Local Network).

Both phones (or a phone and a simulator) must use the same node. Some guest and campus
networks isolate clients from each other; use a home network or a personal hotspot.

## 5. Tests

```sh
# App unit tests: C crypto through the Swift wrapper, persistence, wire format, retry.
xcodebuild test -project xat/xat.xcodeproj -scheme xat \
  -destination 'platform=iOS Simulator,name=iPhone 17'

# End to end: real node, two simulators, the real UI.
# Removes the xat app, its chats and settings from both simulators. Port 8000 must be free.
xat/scripts/e2e.sh                       # evidence in xat/build/e2e/
SIM_A="iPhone Air" SIM_B="iPhone 16e" xat/scripts/e2e.sh /some/output/dir

# C library and C <-> Python interoperability.
cd E2EE/libe2ee && make test && make interop
```

If `xcodebuild` can't find a simulator by name, list them with
`xcrun simctl list devices available` and use `-destination 'platform=iOS Simulator,id=<UDID>'`.

The end-to-end test lives in the `xatUITests` target (scheme **xatE2E**) and is skipped
unless the script runs it. The script pairs through the pasteboard, exchanges messages
both ways, relaunches one app mid-conversation, stops the node to force a failed send,
retries it, takes screenshots, and checks that `/getnotesjson` holds only ciphertext at
changing addresses.

A Release build for devices, without signing:

```sh
xcodebuild -project xat/xat.xcodeproj -scheme xat -configuration Release \
  -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

## Known limitations

**Transport and node (development only)**
- The app accepts **any certificate** from the configured node host
  (`NodeTrustDelegate`). An active attacker on the network can impersonate the node,
  see addresses and traffic timing, and drop or reorder notes. Message contents stay
  end-to-end encrypted. Certificate pinning needs a node with a stable certificate.
- The node is a single in-memory process without authentication or rate limits.
  Anyone can read the board and post to any address.
- If the node restarts before a posted note has been read, the note is lost while the
  sender shows it as sent. The receiver keeps waiting at that address, so that direction
  of the chat stops working: delete the chat on both sides and pair again.
- The app polls each conversation every 2 seconds, only while in the foreground. No push
  notifications.

**Keys and storage**
- Session state, including all ratchet secrets, is saved with the messages in one file
  in Application Support, with iOS file protection and excluded from backups. It is
  **not** wrapped with a Secure Enclave key or stored in the Keychain.
- Message history and the pending invite are stored unencrypted beyond file protection.
- Swift copies of secrets (`Data`, strings) are not reliably wiped; the C library wipes
  its own buffers.
- Chats created with the earlier mock engine can't be restored: delete them and pair again.

**Protocol**
- No identity keys or X3DH: possession of the invite is the only authentication.
- The address chain assumes notes are read in order (see `E2EE/libe2ee/README.md`).
- If a send fails and the contact never receives it, later messages wait behind it
  until it is retried.

**Python reference vs. C**
- The C library is wire-compatible with `E2EE/protocol/` (ratchet, addresses, padding,
  note JSON). The app does **not** interoperate with the Python middleware as a chat
  client: the app encrypts a JSON payload `{"type","text","ts"}` while the middleware
  encrypts the bare message string, and the Python code has no reader or writer for the
  129-byte invite.
