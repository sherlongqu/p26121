import SwiftUI
import AppKit

final class CompanionAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
}

@main
struct BitLockerNTFSCompanionApp: App {
    @NSApplicationDelegateAdaptor(CompanionAppDelegate.self) var appDelegate
    @StateObject private var appState = CompanionAppState()

    var body: some Scene {
        WindowGroup("BitLocker & NTFS Manager") {
            MenuBarControlView(state: appState)
        }
        .windowResizability(.contentSize)

        MenuBarExtra("BitLocker NTFS", systemImage: "externaldrive.fill.badge.checkmark") {
            MenuBarControlView(state: appState)
        }
        .menuBarExtraStyle(.window)
    }
}
