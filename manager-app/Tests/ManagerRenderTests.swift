import AppKit
import SwiftUI

@main
struct ManagerRenderTests {
    @MainActor
    static func main() async throws {
        let args = CommandLine.arguments
        let home = URL(fileURLWithPath: args[1])
        let dest = URL(fileURLWithPath: args[2])
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let store = BridgeStore(home: home)
        await store.refresh()
        await store.diagnostics("daemon")
        guard store.current?.prefixURL.path.hasPrefix(home.path + "/") == true, store.report?.ready == true,
              !store.workspaces.isEmpty, store.dccEnabled, !store.sessions.isEmpty,
              let first = store.snapshotList?.snapshots.first else {
            throw BridgeCLIError.commandFailed(store.banner?.text ?? "Missing fixture state")
        }
        let cli = BridgeCLI(bridgeURL: store.current!.bridgeURL)
        _ = try await cli.data(.temporary("demo", .readWrite, 30, .readOnly))
        await store.refreshOverview()
        guard store.workspaces.first?.access == .readWrite, store.workspaces.first?.expiresAt != nil else {
            throw BridgeCLIError.commandFailed("Permission update not reflected")
        }
        _ = try await cli.data(.access("demo", .workspace))
        await store.refreshOverview()
        guard store.workspaces.first?.access == .workspace else {
            throw BridgeCLIError.commandFailed("Permission restoration not reflected")
        }
        await store.showSnapshot(first.id)
        if let row = store.sessions.first { await store.showSession(row.id) }
        let frame = NSRect(x: 0, y: 0, width: 850, height: 680)
        let window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let sections = ManagerSection.allCases
        for index in 0...sections.count {
            let isMenu = index == sections.count
            let size = isMenu ? NSRect(x: 0, y: 0, width: 370, height: 365) : frame
            let name = isMenu ? "菜单栏" : sections[index].rawValue
            let screen = isMenu ? AnyView(MenuBarPopoverView(store: store)) :
                                  AnyView(ManagerContent(store: store, section: sections[index]))
            let page = screen
                .frame(width: size.width, height: size.height)
                .background(Color(nsColor: .windowBackgroundColor))
                .environment(\.locale, Locale(identifier: "zh_CN"))
            let view = NSHostingView(rootView: page)
            window.setContentSize(size.size)
            view.frame = size
            window.contentView = view
            window.layoutIfNeeded()
            try await Task.sleep(for: .milliseconds(150))
            view.layoutSubtreeIfNeeded()
            guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else {
                throw BridgeCLIError.commandFailed("View capture failed")
            }
            view.cacheDisplay(in: view.bounds, to: bitmap)
            guard bitmap.pixelsWide >= Int(size.width), bitmap.pixelsHigh >= Int(size.height),
                  let data = bitmap.representation(using: .png, properties: [:]), data.count > 11000 else {
                throw BridgeCLIError.commandFailed("Empty view " + name)
            }
            try data.write(to: dest.appendingPathComponent(name + ".png"))
        }
        window.close()
        print("ManagerRenderTests ALL PASSED (\(ManagerSection.allCases.count + 1) checks)")
    }
}
