import SwiftUI

struct CreateInviteView: View {
    var onOpenChat: (Conversation.ID) -> Void

    @Environment(ChatStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var nickname = ""
    @State private var created: Conversation.ID?
    @State private var invite: Data?
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if let invite {
                    InviteSection(invite: invite)
                } else {
                    Section {
                        TextField("Contact nickname", text: $nickname)
                    } footer: {
                        Text("Only you see this name.")
                    }
                    Section {
                        Button("Create invite", action: create)
                    } footer: {
                        if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                    }
                }
            }
            .navigationTitle("New invite")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if let created {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Open chat") {
                            dismiss()
                            onOpenChat(created)
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                    }
                }
            }
        }
    }

    private func create() {
        do {
            let id = try store.createInvite(nickname: nickname)
            created = id
            // Held locally so the code stays on screen even if the contact joins right away.
            invite = store.conversation(id)?.invite
        } catch {
            errorMessage = "Couldn't create the invite: \(error.localizedDescription)"
        }
    }
}

/// QR code plus copyable text for an invite. Used inside a `Form`.
struct InviteSection: View {
    let invite: Data
    @State private var copied = false

    var body: some View {
        let code = InviteCode.encode(invite)
        Section {
            QRCodeView(text: code)
                .frame(maxWidth: 280)
                .frame(maxWidth: .infinity)
        } footer: {
            Text("Share this invite privately with one person. Anyone who gets it can join in their place.")
        }
        Section {
            Text(code)
                .font(.footnote.monospaced())
                .textSelection(.enabled)
            Button(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc") {
                UIPasteboard.general.string = code
                copied = true
            }
            ShareLink(item: code) {
                Label("Share", systemImage: "square.and.arrow.up")
            }
        }
    }
}
