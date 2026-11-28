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
                .onChange(of: scenePhase, initial: true) { _, phase in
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
        store = ChatStore(dag: dag)
        peers = PeerManager(dag: dag)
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
