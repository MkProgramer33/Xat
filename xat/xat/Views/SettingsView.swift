import SwiftUI

struct SettingsView: View {
    @Environment(ChatStore.self) private var store
    @Environment(PeerManager.self) private var peers
    @Environment(\.dismiss) private var dismiss
    @State private var displayName = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    NavigationLink {
                        PeersView()
                    } label: {
                        LabeledContent("Network & peers", value: NetworkSummary.text(peers))
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 6) {
                        if !peers.mismatchedNodes.isEmpty {
                            Label(
                                "Pin mismatch: \(peers.mismatchedNodes.map(\.hostPort).joined(separator: ", ")). See Network & peers.",
                                systemImage: "exclamationmark.triangle.fill"
                            )
                            .foregroundStyle(.red)
                        }
                        Text("Messages travel through public nodes.")
                    }
                }
                Section {
                    TextField("Optional", text: $displayName)
                } header: {
                    Text("My display name")
                } footer: {
                    Text("Sent encrypted when you join a chat. It is used only if your contact didn't give you a nickname.")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                }
            }
            .onAppear { displayName = store.displayName }
        }
    }

    private func save() {
        store.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        dismiss()
    }
}

/// How well connected the phone is, in a few words.
enum NetworkSummary {
    static func text(_ peers: PeerManager) -> String {
        let nodes = peers.reachableNodes
        guard nodes > 0 else { return "No nodes" }
        return "\(nodes) node\(nodes == 1 ? "" : "s")"
    }
}
