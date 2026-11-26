import SwiftUI

struct SettingsView: View {
    @Environment(ChatStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var nodeURL = ""
    @State private var displayName = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(ChatStore.defaultNodeURL, text: $nodeURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Use default") { nodeURL = ChatStore.defaultNodeURL }
                } header: {
                    Text("Node URL")
                } footer: {
                    VStack(alignment: .leading, spacing: 6) {
                        if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                        Text("Development mode: this node's certificate is accepted without verification. On a real device, use your computer's local IP address.")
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
            .onAppear {
                nodeURL = store.nodeURL
                displayName = store.displayName
            }
            .onChange(of: nodeURL) { errorMessage = nil }
        }
    }

    private func save() {
        do {
            try store.setNodeURL(nodeURL)
            store.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
