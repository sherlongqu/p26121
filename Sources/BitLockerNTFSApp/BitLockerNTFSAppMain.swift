import SwiftUI
import AppKit

final class CompanionAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

@main
struct BitLockerNTFSCompanionApp: App {
    @NSApplicationDelegateAdaptor(CompanionAppDelegate.self) var appDelegate
    @StateObject private var appState = CompanionAppState()
    @StateObject private var explorerVM = ExplorerViewModel()

    var body: some Scene {
        WindowGroup("BitLocker & NTFS Explorer") {
            ExplorerMainView(vm: explorerVM)
        }

        MenuBarExtra("BitLocker NTFS", systemImage: "externaldrive.fill.badge.checkmark") {
            MenuBarControlView(state: appState)
        }
        .menuBarExtraStyle(.window)
    }
}
