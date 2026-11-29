import SwiftUI

/// Seed nodes, every node learned from peers, and phones on the local network.
struct PeersView: View {
    @Environment(PeerManager.self) private var peers
    @State private var newSeed = ""
    @State private var newPin = ""
    @State private var errorMessage: String?
    /// The node whose removal is being confirmed.
    @State private var removal: NodeRecord?

    var body: some View {
        // Refreshes the "x s ago" texts.
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            List {
                lan(now: timeline.date)
                nodes(peers.seeds, title: "Seed nodes", now: timeline.date)
                nodes(peers.directory.learned, title: "Learned nodes", now: timeline.date)
                addSeed
                device
            }
        }
        .navigationTitle("Network")
        .navigationBarTitleDisplayMode(.inline)
        .alert(
            "Remove node and pin?",
            isPresented: Binding(get: { removal != nil }, set: { if !$0 { removal = nil } }),
            presenting: removal
        ) { record in
            Button("Remove", role: .destructive) { remove(record) }
            Button("Cancel", role: .cancel) {}
        } message: { record in
            Text("The next key \(record.hostPort) presents will be trusted. Do this only if you know why its key changed. A peer may teach the app this node again.")
        }
    }

    private func nodes(_ records: [NodeRecord], title: String, now: Date) -> some View {
        Section(title) {
            ForEach(records) { record in
                PeerRow(
                    name: record.hostPort,
                    detail: status(record, now: now),
                    color: record.isReachable ? .green : record.failures > 0 || record.pinStatus == .mismatch ? .red : .gray,
                    pin: pinText(record)
                )
                .accessibilityIdentifier("node \(record.hostPort)")
                .swipeActions {
                    Button(record.isSeed ? "Remove" : "Forget", systemImage: "trash", role: .destructive) {
                        remove(record)
                    }
                }
                if let rejected = record.rejectedPin {
                    mismatchWarning(record, rejected: rejected)
                }
            }
            if records.isEmpty {
                Text("None yet").foregroundStyle(.secondary)
            }
        }
    }

    private func status(_ record: NodeRecord, now: Date) -> String {
        if record.isReachable, let last = record.lastSuccess {
            return "Internet · reachable · synced \(ago(last, now))"
        }
        if record.failures > 0 {
            let seen = record.lastSuccess.map { "last success \(ago($0, now))" } ?? "never reached"
            return "Internet · unreachable · \(record.failures) failure\(record.failures == 1 ? "" : "s") · \(seen)"
        }
        return "Internet · not contacted yet"
    }

    private func pinText(_ record: NodeRecord) -> String {
        guard let pin = record.pin else { return "No pin · TOFU pending" }
        let source = switch record.pinSource {
        case .user: "entered by you"
        case .firstContact: "from first contact"
        case .learned: "from a peer"
        case nil: "stored"
        }
        let state = switch record.pinStatus {
        case .pinned: "pinned"
        case .pending: "TOFU pending"
        case .mismatch: "pin mismatch"
        }
        return "Pin \(NodePinning.short(pin)) · \(state) (\(source))"
    }

    private func mismatchWarning(_ record: NodeRecord, rejected: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Pin mismatch: connection refused", systemImage: "exclamationmark.triangle.fill")
                .font(.callout.bold())
            Text("\(record.hostPort) presented another key (\(NodePinning.short(rejected))). Someone may be impersonating it. Nothing is sent to it.")
                .font(.caption)
            Button("Remove node and pin", role: .destructive) { removal = record }
                .font(.callout)
                .buttonStyle(.bordered)
        }
        .foregroundStyle(.red)
        .listRowBackground(Color.red.opacity(0.1))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("pin-mismatch \(record.hostPort)")
    }

    private func remove(_ record: NodeRecord) {
        if record.isSeed { peers.removeSeed(record.id) } else { peers.forget(record.id) }
    }

    private func lan(now: Date) -> some View {
        Section {
            ForEach(peers.lan.peers) { peer in
                PeerRow(
                    name: "Phone \(peer.id.prefix(8))",
                    detail: "LAN · connected · \(peer.foundByBonjour ? "found by Bonjour" : "address from a node")"
                        + " · heard \(ago(peer.lastReceived, now))",
                    color: .green
                )
                .accessibilityIdentifier("lan-peer")
            }
            if peers.lan.peers.isEmpty {
                Text("No phones connected").foregroundStyle(.secondary)
            }
        } header: {
            Text("Nearby phones (LAN)")
        } footer: {
            if let problem = peers.lan.problem { Text(problem).foregroundStyle(.orange) }
        }
    }

    private var addSeed: some View {
        Section {
            TextField("https://host:port", text: $newSeed)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onSubmit(add)
            TextField("Pin (optional)", text: $newPin)
                .font(.callout.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onSubmit(add)
                .accessibilityIdentifier("seed-pin")
            Button("Add seed node", action: add)
                .disabled(newSeed.trimmingCharacters(in: .whitespaces).isEmpty)
            Button("Use only the default (\(PeerManager.defaultSeed))") { peers.useDefaultSeed() }
        } header: {
            Text("Add a seed")
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                Text("Seeds are only the way in: every node learned from them is remembered, and any one is enough. Each node is held to one key. Paste the pin_sha256 the node prints at startup, or leave it blank to trust the key seen on first contact. Swipe a node to remove it and its pin.")
            }
        }
    }

    private var device: some View {
        Section("This phone") {
            LabeledContent("Node ID", value: String(peers.nodeID.prefix(8)))
            LabeledContent("LAN address", value: peers.lan.address ?? "none")
        }
    }

    private func add() {
        do {
            try peers.addSeed(newSeed, pin: newPin)
            newSeed = ""
            newPin = ""
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func ago(_ date: Date, _ now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(date)))
        return seconds < 120 ? "\(seconds) s ago" : "\(seconds / 60) min ago"
    }
}

private struct PeerRow: View {
    let name: String
    let detail: String
    let color: Color
    var pin: String?

    var body: some View {
        HStack(spacing: 10) {
            Circle().fill(color).frame(width: 10, height: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(name).font(.callout.monospaced())
                Text(detail).font(.caption).foregroundStyle(.secondary)
                if let pin {
                    Text(pin).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }
}
