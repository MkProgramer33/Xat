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
    @State private var store = ChatStore()

    var body: some Scene {
        WindowGroup {
            ChatListView()
                .environment(store)
                .onChange(of: scenePhase, initial: true) { _, phase in
                    switch phase {
                    case .active: store.activate()
                    case .background: store.deactivate()
                    default: break
                    }
                }
        }
    }
}
