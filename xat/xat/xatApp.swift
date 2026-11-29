//
//  xatApp.swift
//  xat
//
//  Created by Mikel Ánxel Garzón Gomes on 22/11/26.
//

import SwiftUI

@main
struct xatApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            ChatListView()
                .environment(model.store)
                .environment(model.peers)
                .integrityWarning(SecurityPolicy.shared)
                .onChange(of: scenePhase, initial: true) { old, phase in
                    // Launch is covered by AppModel.init; this re-checks on foregrounding.
                    if phase == .active, old != .active { SecurityPolicy.shared.evaluate() }
                    switch phase {
                    case .active: model.activate()
                    case .background: model.deactivate()
                    default: break
                    }
                }
        }
    }
}

/// The app's long-lived objects: one board shared by the chats and the network.
final class AppModel {
    let store: ChatStore
    let peers: PeerManager
    private let dag = DagStore.applicationSupport

    init() {
        // First, so that the checks have run before saved data is loaded.
        SecurityPolicy.shared.evaluate()
        // Strict mode only: a hostile device unlocks nothing.
        SecureStore.shared.obey(SecurityPolicy.shared)
        store = ChatStore(dag: dag)
        peers = PeerManager(dag: dag)
        Self.dropDecryptedState(onRestrictionBy: SecurityPolicy.shared, chats: store, board: dag)
    }

    /// If access is restricted, now or later, empties what was already loaded.
    static func dropDecryptedState(onRestrictionBy policy: SecurityPolicy, chats: ChatStore, board: DagStore) {
        policy.onRestriction { [weak chats, weak board] _ in
            chats?.lock()
            Task { await board?.lock() }
        }
    }

    func activate() {
        store.activate()
        peers.start()
    }

    func deactivate() {
        peers.stop()
        store.deactivate()
        // Save the board before iOS suspends the app.
        let application = UIApplication.shared
        var task = UIBackgroundTaskIdentifier.invalid
        let end = {
            guard task != .invalid else { return }
            application.endBackgroundTask(task)
            task = .invalid
        }
        task = application.beginBackgroundTask(expirationHandler: end)
        Task { [dag] in
            await dag.flush()
            end()
        }
    }
}
