import AVFoundation
import SwiftUI
import VisionKit

struct JoinInviteView: View {
    var onJoined: (Conversation.ID) -> Void

    @Environment(ChatStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var nickname = ""
    @State private var inviteText = ""
    @State private var errorMessage: String?
    @State private var isScanning = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Contact nickname", text: $nickname)
                } footer: {
                    Text("Only you see this name.")
                }
                Section {
                    TextField("Paste the invite here", text: $inviteText, axis: .vertical)
                        .font(.footnote.monospaced())
                        .lineLimit(3...6)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    PasteButton(payloadType: String.self) { strings in
                        inviteText = strings.first ?? ""
                    }
                    // Unsupported on the Simulator and older hardware.
                    if DataScannerViewController.isSupported {
                        Button("Scan QR", systemImage: "qrcode.viewfinder") {
                            Task { await startScanning() }
                        }
                    }
                } header: {
                    Text("Invite")
                } footer: {
                    if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Join chat")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Join", action: join)
                        .disabled(inviteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onChange(of: inviteText) { errorMessage = nil }
            .sheet(isPresented: $isScanning) {
                NavigationStack {
                    QRScannerView { code in
                        inviteText = code
                        isScanning = false
                    }
                    .ignoresSafeArea(edges: .bottom)
                    .navigationTitle("Scan invite")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { isScanning = false }
                        }
                    }
                }
            }
        }
    }

    private func startScanning() async {
        guard await AVCaptureDevice.requestAccess(for: .video), DataScannerViewController.isAvailable else {
            errorMessage = "The camera isn't available. Check camera access in the Settings app."
            return
        }
        isScanning = true
    }

    private func join() {
        do {
            let id = try store.join(inviteText: inviteText, nickname: nickname)
            dismiss()
            onJoined(id)
        } catch SecureSessionError.invalidInvite {
            errorMessage = "That isn't a valid invite."
        } catch {
            errorMessage = "Couldn't join: \(error.localizedDescription)"
        }
    }
}
