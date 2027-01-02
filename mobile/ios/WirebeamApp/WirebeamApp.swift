import SwiftUI

@main
struct WirebeamApp: App {
    @StateObject private var store = WirebeamStore()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(store)
        }
    }
}
