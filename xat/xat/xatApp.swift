//
//  xatApp.swift
//  xat
//
//  Created by Mikel Ánxel Garzón Gomes on 22/11/26.
//

import SwiftUI
import CoreData

@main
struct xatApp: App {
    let persistenceController = PersistenceController.shared

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(\.managedObjectContext, persistenceController.container.viewContext)
        }
    }
}
