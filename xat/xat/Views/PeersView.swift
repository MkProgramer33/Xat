import SwiftUI

/// Seed nodes, every node learned from peers, and phones on the local network.
struct PeersView: View {
    @Environment(PeerManager.self) private var peers
    @State private var newSeed = ""
    @State private var errorMessage: String?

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
    }

    private func nodes(_ records: [NodeRecord], title: String, now: Date) -> some View {
        Section(title) {
            ForEach(records) { record in
                PeerRow(
                    name: record.hostPort,
                    detail: status(record, now: now),
                    color: record.isReachable ? .green : record.failures > 0 ? .red : .gray
                )
                .accessibilityIdentifier("node \(record.hostPort)")
                .swipeActions {
                    Button(record.isSeed ? "Remove" : "Forget", systemImage: "trash", role: .destructive) {
                        if record.isSeed { peers.removeSeed(record.id) } else { peers.forget(record.id) }
                    }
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
            Button("Add seed node", action: add)
                .disabled(newSeed.trimmingCharacters(in: .whitespaces).isEmpty)
            Button("Use only the default (\(PeerManager.defaultSeed))") { peers.useDefaultSeed() }
        } header: {
            Text("Add a seed")
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                Text("Seeds are only the way in: every node learned from them is remembered, and any one is enough. Development mode: node certificates are accepted without verification. Swipe a node to remove it.")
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
            try peers.addSeed(newSeed)
            newSeed = ""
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

    var body: some View {
        HStack(spacing: 10) {
            Circle().fill(color).frame(width: 10, height: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(name).font(.callout.monospaced())
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
