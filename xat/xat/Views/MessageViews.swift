import SwiftUI

struct MessageBubble: View {
    let message: ChatMessage
    var onRetry: () -> Void

    var body: some View {
        VStack(alignment: message.isMine ? .trailing : .leading, spacing: 2) {
            Text(message.text)
                .textSelection(.enabled)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .foregroundStyle(message.isMine ? Color.white : Color.primary)
                .background(
                    message.isMine ? Color.accentColor : Color(.secondarySystemBackground),
                    in: .rect(cornerRadius: 18)
                )
            HStack(spacing: 4) {
                Text(message.date, format: .dateTime.hour().minute())
                switch message.delivery {
                case .sending:
                    Image(systemName: "clock").accessibilityLabel("Sending")
                case .pending:
                    Label("Pending", systemImage: "clock.arrow.circlepath")
                        .accessibilityIdentifier("pending")
                case .sent:
                    Image(systemName: "checkmark").accessibilityLabel("Sent")
                case .failed:
                    Button("Not sent · Retry", systemImage: "exclamationmark.circle.fill", action: onRetry)
                        .foregroundStyle(.red)
                case nil:
                    EmptyView()
                }
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
        }
        .padding(message.isMine ? .leading : .trailing, 48)
        .frame(maxWidth: .infinity, alignment: message.isMine ? .trailing : .leading)
    }
}

/// The system line that stands for the invisible `hello` message.
struct SessionLine: View {
    let message: ChatMessage
    var onRetry: () -> Void

    var body: some View {
        Group {
            switch message.delivery {
            case .sending, .pending:
                Label("Establishing secure session…", systemImage: "hourglass")
            case .failed:
                Button("Couldn't establish the session · Retry", systemImage: "arrow.clockwise", action: onRetry)
                    .foregroundStyle(.red)
            case .sent, nil:
                Label("Secure session established", systemImage: "checkmark.shield")
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.vertical, 8)
    }
}
