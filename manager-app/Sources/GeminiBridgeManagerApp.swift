import SwiftUI

enum ManagerSection: String, CaseIterable, Identifiable {
    case overview = "概览"
    case workspaces = "工作区"
    case modules = "工具模块"
    case remote = "远端主机"
    case snapshots = "快照与回滚"
    case sessions = "会话与引擎"
    case diagnostics = "诊断与日志"

    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "gauge.with.dots.needle.33percent"
        case .workspaces: "folder"
        case .modules: "square.grid.2x2"
        case .remote: "server.rack"
        case .snapshots: "clock.arrow.circlepath"
        case .sessions: "terminal"
        case .diagnostics: "stethoscope"
        }
    }
}

#if !MANAGER_RENDER_TEST
@main
struct GeminiBridgeManagerApp: App {
    @State private var store = BridgeStore()

    var body: some Scene {
        Window("Gemini Bridge Manager", id: "main") {
            ManagerRootView(store: store)
                .frame(minWidth: 930, minHeight: 610)
        }
        .defaultSize(width: 1110, height: 730)
        MenuBarExtra {
            MenuBarPopoverView(store: store)
        } label: {
            Label(store.menuLabel, systemImage: store.menuIcon)
        }.menuBarExtraStyle(.window)
    }
}

#endif

struct ManagerRootView: View {
    let store: BridgeStore
    @State private var selection: ManagerSection? = .overview

    var body: some View {
        NavigationSplitView {
            ManagerSidebar(selection: $selection, store: store)
        } detail: {
            ManagerDetailView(store: store, selection: selection ?? .overview)
        }
        .task { store.startMonitoring(); await store.refresh() }
    }
}

private struct ManagerSidebar: View {
    @Binding var selection: ManagerSection?
    let store: BridgeStore

    var body: some View {
        List(ManagerSection.allCases, selection: $selection) { section in
            HStack(spacing: 8) {
                Image(systemName: section.symbol)
                    .symbolRenderingMode(.monochrome)
                    .font(.system(size: 13.5, weight: .medium))
                    .frame(width: 18, alignment: .center)
                    .foregroundStyle(selection == section ? Color.white : Color.accentColor)
                    .accessibilityHidden(true)
                Text(section.rawValue)
            }
            .tag(section)
        }
        .listStyle(.sidebar)
        .navigationSplitViewColumnWidth(min: 178, ideal: 200, max: 245)
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 6) {
                Divider()
                StatusLight(store: store)
                Text("Gemini Bridge Manager 1.3.0")
                    .font(.caption2).foregroundStyle(.secondary)
            }
            .padding(14)
        }
    }
}

private struct ManagerDetailView: View {
    let store: BridgeStore
    let selection: ManagerSection

    var body: some View {
        VStack(spacing: 0) {
            if let banner = store.banner {
                HStack {
                    Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(banner.isError ? Color.orange : Color.green)
                    Text(banner.text).textSelection(.enabled).lineLimit(4)
                    Spacer()
                    Button("关闭", systemImage: "xmark") { store.banner = nil }
                        .labelStyle(.iconOnly).buttonStyle(.plain).accessibilityLabel("关闭提示")
                }
                .padding(.horizontal, 24).padding(.vertical, 10)
                .background(.quaternary.opacity(0.5))
            }
            ApprovalBannerList(store: store)
            ManagerContent(store: store, section: selection)
                .disabled(store.mutating)
        }
        .navigationTitle(selection.rawValue)
        .toolbar {
            ToolbarItemGroup {
                if store.loading || store.mutating { ProgressView().controlSize(.small) }
                Button("刷新", systemImage: "arrow.clockwise") {
                    Task {
                        await store.refresh()
                        if selection == .diagnostics { await store.diagnostics() }
                    }
                }
                .help("刷新当前安装").keyboardShortcut("r").disabled(store.loading || store.mutating)
            }
        }
    }
}

struct ManagerContent: View {
    let store: BridgeStore
    let section: ManagerSection
    var body: some View {
        if store.current == nil && section != .diagnostics {
            ContentUnavailableView("未找到 v1.3.0", systemImage: "externaldrive.badge.questionmark",
                                   description: Text("请先并存安装 v1.3.0，然后刷新。旧版安装可在“诊断与日志”中查看。"))
        } else {
            switch section {
            case .overview: OverviewView(store: store)
            case .workspaces: WorkspacesView(store: store)
            case .modules: ModulesView(store: store)
            case .remote: RemoteHostsView(store: store)
            case .snapshots: SnapshotsView(store: store)
            case .sessions: DaemonAndDCCView(store: store)
            case .diagnostics: DiagnosticsView(store: store)
            }
        }
    }
}

struct PanelPage<Content: View>: View {
    let title: String
    let hint: String
    @ViewBuilder let content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(title).font(.largeTitle.weight(.semibold)).accessibilityAddTraits(.isHeader)
                    Text(hint).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                content
            }
            .frame(maxWidth: 1050, alignment: .leading)
            .padding(26)
            .frame(maxWidth: .infinity)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

struct Panel<Content: View>: View {
    let title: String
    let symbol: String
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(title, systemImage: symbol)
                .font(.headline).labelStyle(.titleAndIcon)
                .accessibilityAddTraits(.isHeader)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .background(.background, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(.separator.opacity(0.55), lineWidth: 0.6))
    }
}

struct Tag: View {
    let text: String
    var color: Color = .secondary
    var body: some View {
        Text(text).font(.caption.weight(.medium)).foregroundStyle(color)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(color.opacity(0.11), in: Capsule())
    }
}

struct StatusLight: View {
    let store: BridgeStore
    var body: some View {
        HStack(spacing: 7) {
            Circle()
                .fill(store.report?.ready == true ? Color.green : store.paused ? .orange : .secondary)
                .frame(width: 9, height: 9)
                .accessibilityHidden(true)
            Text(store.stateText).fontWeight(.medium)
        }
    }
}

struct ConsoleText: View {
    let text: String
    var body: some View {
        ScrollView([.vertical, .horizontal]) {
            Text(verbatim: text.isEmpty ? "暂无输出" : text)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled).padding(12)
        }
        .frame(maxWidth: .infinity, minHeight: 120, maxHeight: 240, alignment: .topLeading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))
    }
}
