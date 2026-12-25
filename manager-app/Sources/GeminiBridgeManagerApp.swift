import SwiftUI

enum ManagerSection: String, CaseIterable, Identifiable {
    case overview
    case projects
    case tasks
    case diagnostics
    case history

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览与连接"
        case .projects: return "项目管理"
        case .tasks: return "白名单命令"
        case .diagnostics: return "静态体检"
        case .history: return "历史与日志"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .projects: return "folder"
        case .tasks: return "terminal"
        case .diagnostics: return "stethoscope"
        case .history: return "clock.arrow.circlepath"
        }
    }
}

@main
struct GeminiBridgeManagerApp: App {
    @State private var store = BridgeStore()

    var body: some Scene {
        Window("Gemini Bridge Manager", id: "main") {
            ManagerRootView(store: store)
                .frame(minWidth: 920, minHeight: 620)
        }
        .defaultSize(width: 1120, height: 740)
    }
}

private struct ManagerRootView: View {
    let store: BridgeStore
    @State private var selection: ManagerSection? = .overview

    var body: some View {
        NavigationSplitView {
            List(ManagerSection.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.systemImage)
                    .tag(section)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 230)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 4) {
                    Divider()
                    Text(store.selectedInstallation.map { "Bridge v\($0.version)" } ?? "未检测到安装")
                        .font(.caption.weight(.semibold))
                    Text("Gemini Bridge Manager 0.8.1")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
        } detail: {
            VStack(spacing: 0) {
                if let banner = store.statusBanner {
                    HStack(spacing: 8) {
                        Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(banner.isError ? .red : .green)
                        Text(verbatim: banner.text)
                            .font(.callout)
                        Spacer()
                        Button {
                            store.clearBanner()
                        } label: {
                            Image(systemName: "xmark")
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("关闭提示")
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background((banner.isError ? Color.red : Color.green).opacity(0.12))
                }
                Group {
                    switch selection ?? .overview {
                    case .overview: OverviewView(store: store)
                    case .projects: ProjectsView(store: store)
                    case .tasks: TasksView(store: store)
                    case .diagnostics: DiagnosticsView(store: store)
                    case .history: HistoryAndLogsView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .animation(.easeInOut(duration: 0.18), value: store.statusBanner?.id)
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button {
                        Task {
                            store.discoverInstallations()
                            await store.refreshAll()
                        }
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                    .disabled(store.isLoading)
                }
            }
        }
        .task {
            await store.refreshAll()
        }
    }
}
