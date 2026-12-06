import SwiftUI

@main
struct BitLockerNTFSCompanionApp: App {
    @StateObject private var appState = CompanionAppState()

    var body: some Scene {
        MenuBarExtra("BitLocker NTFS", systemImage: "externaldrive.fill.badge.checkmark") {
            MenuBarControlView(state: appState)
        }
        .menuBarExtraStyle(.window)

        WindowGroup("BitLocker & NTFS Manager") {
            MenuBarControlView(state: appState)
        }
        .windowResizability(.contentSize)
    }
}
