import AppKit
import Foundation
import Observation

@MainActor
@Observable
final class BridgeStore {
    struct Banner: Identifiable {
        let id = UUID()
        let text: String
        let isError: Bool
    }
    struct Conflict: Identifiable {
        let id = UUID()
        let command: OwnerCommand
        let paths: [String]
    }

    private(set) var installations: [BridgeInstallation] = []
    private(set) var report: DoctorReport?
    private(set) var rawReport = ""
    private(set) var config: ClientConfigSnippet?
    private(set) var workspaces: [WorkspaceEntry] = []
    private(set) var snapshotList: SnapshotList?
    private(set) var details: [String: SnapshotDetail] = [:]
    private(set) var activity: [ActivityEntry] = []
    private(set) var companions: [CompanionReport.Row] = []
    private(set) var network: NetworkReport?
    private(set) var configCopied = false
    var outputLines = 80
    var menuIcon: String {
        if !daemonUp { return "bolt.slash" }
        if paused { return "pause.circle.fill" }
        if running > 0 { return "play.circle.fill" }
        return report?.ready == true ? "checkmark.circle" : "exclamationmark.circle"
    }
    var clientText: String {
        guard let client = report?.clientActivity, let seen = client.lastSeenAt else {
            return "尚未收到 Gemini / MCP 通信"
        }
        let seconds = max(0, Int(Date.now.timeIntervalSince1970 - seen))
        return "Gemini / MCP · \(seconds) 秒前 · \(client.lastTool ?? "")"
    }
    var diagnosticSummary: String {
        let errors = activity.filter { !$0.ok }.prefix(10).map { "\($0.tool) · \($0.error ?? "未知错误")" }
        let available = tools.compactMap { $0.value == nil ? nil : $0.key }.sorted()
        return (["Gemini Bridge \(report?.displayVersion ?? "—") · \(stateText)", clientText,
                 "工具链 " + available.joined(separator: "、"), "近期错误 \(errors.count) 条"] + errors).joined(separator: "\n")
    }
    private(set) var sessions: [AgentSessionSummary] = []
    private(set) var session: AgentSessionSummary?
    private(set) var editors: [EditorSession] = []
    private(set) var tools: [String: String?] = [:]
    private(set) var logText = ""
    private(set) var loading = false
    private(set) var mutating = false
    private(set) var pluginCommand: String?
    var banner: Banner?
    var conflict: Conflict?

    @ObservationIgnored private var refreshID = UUID()
    @ObservationIgnored private var monitoring = false
    @ObservationIgnored private var sessionID: String?
    @ObservationIgnored private var logSource = "daemon"
    @ObservationIgnored private let home: URL

    init(home: URL = FileManager.default.homeDirectoryForCurrentUser) {
        self.home = home
        discover()
    }

    var current: BridgeInstallation? { installations.first(where: \.isCurrent) }
    var paused: Bool { report?.paused == true }
    var daemonUp: Bool { report?.daemon?.alive == true }
    var dccEnabled: Bool { report?.modules?.dcc3D == true }
    var running: Int { report?.activeSessions ?? 0 }
    var stateText: String {
        guard current != nil else { return "未安装" }
        guard let report else { return loading ? "正在检查" : "状态未知" }
        if !report.enabled { return "连接器已停用" }
        if paused { return "已暂停" }
        if !daemonUp { return "Daemon 离线" }
        return report.ready ? "已就绪" : "请登记工作区"
    }

    private var cli: BridgeCLI? { current.map { BridgeCLI(bridgeURL: $0.bridgeURL) } }

    func discover() {
        installations = BridgePrefixDiscovery.discover(homeDirectory: home)
    }

    func notify(_ text: String, error: Bool = false) {
        banner = Banner(text: text, isError: error)
    }

    func copy(_ text: String, name: String) {
        NSPasteboard.general.clearContents()
        if NSPasteboard.general.setString(text, forType: .string) {
            if text == config?.gemini || text == config?.claudeJSON { configCopied = true }
            notify("已复制\(name)")
        } else {
            notify("无法写入剪贴板", error: true)
        }
    }

    func refresh() async {
        discover()
        let id = UUID()
        refreshID = id
        guard let cli else {
            report = nil
            config = nil
            workspaces = []
            sessions = []
            details = [:]
            activity = []
            companions = []
            snapshotList = nil
            editors = []
            loading = false
            return
        }
        loading = true
        defer { if id == refreshID { loading = false } }
        do {
            async let doc = cli.data(.doctor)
            async let folders = cli.get(.workspaces, WorkspaceList.self)
            async let recent = cli.get(.snapshots, SnapshotList.self)
            async let connections = cli.get(.clientConfig, ClientConfigSnippet.self)
            let bytes = try await doc
            let result = try BridgeJSON.decode(DoctorReport.self, bytes)
            guard id == refreshID else { return }
            report = result
            rawReport = BridgeJSON.pretty(bytes)
            let (areas, saved, client) = try await (folders, recent, connections)
            guard id == refreshID else { return }
            workspaces = areas.workspaces
            snapshotList = saved
            config = client
            let available = Set(saved.snapshots.map(\.id))
            details = details.filter { available.contains($0.key) }
            await loadActivity()
            await refreshSessions()
        } catch {
            if id == refreshID && !Task.isCancelled {
                report = nil
                rawReport = ""
                activity = []
                notify(error.localizedDescription, error: true)
            }
        }
    }

    func startMonitoring() {
        guard !monitoring else { return }
        monitoring = true
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(4))
                guard let self else { return }
                if !self.loading && !self.mutating { await self.refreshOverview() }
            }
        }
    }

    private func loadActivity() async {
        guard let cli, daemonUp else { activity = []; return }
        if let response = try? await cli.get(.activity, ActivityReport.self) { activity = response.activity }
    }

    func refreshOverview() async {
        guard let cli else { return }
        let id = refreshID
        do {
            let bytes = try await cli.data(.doctor)
            if id != refreshID { return }
            report = try BridgeJSON.decode(DoctorReport.self, bytes)
            await loadActivity()
            let shown = workspaces.map { AccessSummary(name: $0.name, access: $0.access, expiresAt: $0.expiresAt) }
            if report?.workspaces != shown {

                workspaces = try await cli.get(.workspaces, WorkspaceList.self).workspaces
            }
            rawReport = BridgeJSON.pretty(bytes)
        } catch {
            if !Task.isCancelled && id == refreshID {
                report = nil
                rawReport = ""
                activity = []
                notify(error.localizedDescription, error: true)
            }
        }
    }

    func refreshSessions() async {
        guard let cli else { return }
        let id = refreshID
        do {
            let items = try await cli.get(.sessions, AgentSessions.self)
            guard id == refreshID else { return }
            sessions = items.sessions
            if dccEnabled {
                let live = try await cli.get(.editors, EditorSessions.self)
                guard id == refreshID else { return }
                editors = live.sessions
                let plugins = try await cli.get(.dccStatus, CompanionReport.self)
                if id == refreshID { companions = plugins.workspaces }
            } else {
                editors = []
                companions = []
            }
            if let key = sessionID, items.sessions.contains(where: { $0.id == key }) {
                await showSession(key)
            } else {
                sessionID = nil
                session = nil
            }
        } catch {
            if !Task.isCancelled { notify(error.localizedDescription, error: true) }
        }
    }

    func hideSession() { sessionID = nil; session = nil }

    func showSession(_ id: String) async {
        sessionID = id
        do {
            let output = try await cli?.get(.output(id, outputLines), AgentSessionSummary.self)
            if id == sessionID { session = output }
        } catch { notify(error.localizedDescription, error: true) }
    }

    func showSnapshot(_ id: String) async {
        if details[id] != nil { return }
        do {
            let item = try await cli?.get(.snapshot(id), SnapshotDetail.self)
            details[id] = item
        } catch { notify(error.localizedDescription, error: true) }
    }

    func diff(_ id: String, path: String) async -> SnapshotDiff.File? {
        do { return try await cli?.get(.diff(id, path), SnapshotDiff.self).entries.first }
        catch { notify(error.localizedDescription, error: true); return nil }
    }

    func preview(_ id: String) async -> RollbackPreview? {
        do { return try await cli?.get(.preview(id), RollbackPreview.self) }
        catch { notify(error.localizedDescription, error: true); return nil }
    }

    func diagnostics(_ requested: String? = nil) async {
        let source = requested ?? logSource
        guard let cli else { return }
        logSource = source
        do {
            async let env = cli.get(.toolchain, ToolchainReport.self)
            let tail = try await cli.get(.logs(source), LogTail.self)
            if source == logSource { logText = tail.lines.joined(separator: "\n") }
            tools = try await env.toolchains
            network = try await cli.get(.networkShow, NetworkReport.self)
        } catch { notify(error.localizedDescription, error: true) }
    }

    func perform(_ command: OwnerCommand, _ success: String) {
        guard let cli, !mutating else { return }
        mutating = true
        Task {
            defer { mutating = false }
            do {
                let result = try await cli.data(command)
                if case .networkSet = command { network = try BridgeJSON.decode(NetworkReport.self, result) }
                if case .networkClear = command { network = try BridgeJSON.decode(NetworkReport.self, result) }
                if case .plugin = command {
                    pluginCommand = try BridgeJSON.decode(PluginResult.self, result).command
                }
                notify(success)
                await refresh()
            } catch BridgeCLIError.drift(let paths) {
                let retry: OwnerCommand
                switch command {
                case .rollback(let id, false): retry = .rollback(id, true)
                case .single(let id, let path, false): retry = .single(id, path, true)
                case .range(let id, let head, false): retry = .range(id, head, true)
                default: notify("仍存在冲突，操作已停止", error: true); return
                }
                conflict = Conflict(command: retry, paths: paths)
            } catch {
                notify(error.localizedDescription, error: true)
            }
        }
    }
}
