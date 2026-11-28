import SwiftUI

struct ChatView: View {
    let conversationID: Conversation.ID

    @Environment(ChatStore.self) private var store
    @Environment(PeerManager.self) private var peers
    @State private var draft = ""
    @State private var isShowingInvite = false

    var body: some View {
        if let conversation = store.conversation(conversationID) {
            content(conversation)
        } else {
            ContentUnavailableView("Chat deleted", systemImage: "trash")
        }
    }

    private func content(_ conversation: Conversation) -> some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 8) {
                    ForEach(conversation.messages) { message in
                        switch message.kind {
                        case .hello:
                            SessionLine(message: message) { store.retry(conversationID) }
                        case .text:
                            MessageBubble(message: message) { store.retry(conversationID) }
                        }
                    }
                    if isWaiting(conversation) {
                        waiting(conversation)
                    }
                    Color.clear.frame(height: 1).id(bottomID)
                }
                .padding(.horizontal)
                .padding(.top, 8)
            }
            .defaultScrollAnchor(.bottom, for: .initialOffset)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: conversation.messages.count) {
                withAnimation { proxy.scrollTo(bottomID, anchor: .bottom) }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardDidShowNotification)) { _ in
                withAnimation { proxy.scrollTo(bottomID, anchor: .bottom) }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) { header }
        .safeAreaInset(edge: .bottom, spacing: 0) { composer(conversation) }
        .navigationTitle(conversation.nickname)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $isShowingInvite) {
            if let invite = conversation.invite {
                NavigationStack {
                    Form { InviteSection(invite: invite) }
                        .navigationTitle("Invite")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .confirmationAction) {
                                Button("Done") { isShowingInvite = false }
                            }
                        }
                }
            }
        }
        // The invite disappears once the contact joins.
        .onChange(of: conversation.invite == nil) { _, gone in
            if gone { isShowingInvite = false }
        }
    }

    private let bottomID = "bottom"

    private func isWaiting(_ conversation: Conversation) -> Bool {
        !conversation.isInitiator && !conversation.canSend
    }

    private var header: some View {
        VStack(spacing: 2) {
            Label("End-to-end encrypted", systemImage: "lock.shield.fill")
                .foregroundStyle(.green)
            if !store.hasSession(conversationID) {
                Text("This chat's session can't be restored. Delete it and pair again.")
                    .foregroundStyle(.red)
            } else if let error = store.storageError ?? store.boardError {
                Text(error).foregroundStyle(.red)
            } else if NetworkSummary.isOnline(peers) {
                Text(NetworkSummary.text(peers))
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("network-status")
            } else {
                Text("No peers reachable. Messages wait on this phone.")
                    .foregroundStyle(.orange)
                    .accessibilityIdentifier("network-status")
            }
        }
        .font(.caption)
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.horizontal)
        .padding(.vertical, 6)
        .background(.bar)
    }

    private func waiting(_ conversation: Conversation) -> some View {
        VStack(spacing: 10) {
            ProgressView()
            Text("Waiting for your contact to join…")
                .foregroundStyle(.secondary)
            if conversation.invite != nil {
                Button("Show invite", systemImage: "qrcode") { isShowingInvite = true }
                    .buttonStyle(.bordered)
            }
        }
        .font(.subheadline)
        .padding(.vertical, 32)
    }

    private func composer(_ conversation: Conversation) -> some View {
        let enabled = conversation.canSend && store.hasSession(conversationID)
        let isEmpty = draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return HStack(alignment: .bottom, spacing: 8) {
            TextField("Message", text: $draft, axis: .vertical)
                .lineLimit(1...5)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color(.secondarySystemBackground), in: .rect(cornerRadius: 20))
            Button {
                store.send(draft, in: conversationID)
                draft = ""
            } label: {
                Image(systemName: "arrow.up.circle.fill").font(.system(size: 32))
            }
            .disabled(isEmpty)
            .accessibilityLabel("Send")
        }
        .disabled(!enabled)
        .opacity(enabled ? 1 : 0.5)
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(.bar)
    }
}
