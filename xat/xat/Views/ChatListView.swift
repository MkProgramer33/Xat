import SwiftUI

struct ChatListView: View {
    private enum Sheet: String, Identifiable {
        case create, join, settings
        var id: String { rawValue }
    }

    @Environment(ChatStore.self) private var store
    @State private var path: [Conversation.ID] = []
    @State private var sheet: Sheet?

    private var sorted: [Conversation] {
        store.conversations.sorted { $0.lastActivity > $1.lastActivity }
    }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if let error = store.loadError ?? store.storageError {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
                ForEach(sorted) { conversation in
                    NavigationLink(value: conversation.id) {
                        ConversationRow(conversation: conversation)
                    }
                    .swipeActions {
                        Button("Delete", systemImage: "trash", role: .destructive) {
                            store.delete(conversation.id)
                        }
                    }
                }
            }
            .listStyle(.plain)
            .overlay {
                if store.conversations.isEmpty && store.loadError == nil {
                    ContentUnavailableView {
                        Label("No chats yet", systemImage: "lock.shield")
                    } description: {
                        Text("Invite someone, or join with an invite they sent you.")
                    } actions: {
                        Button("Create invite") { sheet = .create }
                            .buttonStyle(.borderedProminent)
                        Button("Join with invite") { sheet = .join }
                    }
                }
            }
            .navigationTitle("Chats")
            .navigationDestination(for: Conversation.ID.self) { ChatView(conversationID: $0) }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Settings", systemImage: "gearshape") { sheet = .settings }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu("New chat", systemImage: "plus") {
                        Button("Create invite", systemImage: "qrcode") { sheet = .create }
                        Button("Join with invite", systemImage: "qrcode.viewfinder") { sheet = .join }
                    }
                }
            }
            .sheet(item: $sheet) { sheet in
                switch sheet {
                case .create: CreateInviteView { path = [$0] }
                case .join: JoinInviteView { path = [$0] }
                case .settings: SettingsView()
                }
            }
        }
    }
}

private struct ConversationRow: View {
    let conversation: Conversation

    private var preview: String {
        if let message = conversation.lastTextMessage {
            return message.isMine ? "You: \(message.text)" : message.text
        }
        return conversation.canSend ? "Secure session" : "Waiting for your contact to join…"
    }

    var body: some View {
        HStack(spacing: 12) {
            Text(conversation.nickname.prefix(1).uppercased())
                .font(.title3.weight(.semibold))
                .foregroundStyle(.white)
                .frame(width: 44, height: 44)
                .background(Color.accentColor.gradient, in: .circle)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(conversation.nickname).font(.headline).lineLimit(1)
                    Spacer()
                    Text(conversation.lastActivity.chatListLabel)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 4) {
                    if conversation.messages.contains(where: { $0.delivery == .failed }) {
                        Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red)
                    }
                    Text(preview).lineLimit(1)
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

private extension Date {
    var chatListLabel: String {
        Calendar.current.isDateInToday(self)
            ? formatted(date: .omitted, time: .shortened)
            : formatted(date: .abbreviated, time: .omitted)
    }
}
