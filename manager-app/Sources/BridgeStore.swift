import AppKit
import Foundation
import Observation

@Observable
@MainActor
public final class BridgeStore {
    public var installations: [BridgeInstallation] = []
    public var selectedInstallation: BridgeInstallation?

    public var doctor: DoctorReport?
    public var connectorCommand: String?
    public var projects: [ProjectInfo] = []
    public var tasksByProject: [String: [PresetTask]] = [:]

    public var selectedTaskProject: String?
    public var lastScan: TaskScanResponse?
    public var toolchain: ToolchainReport?
    public var toolchainLoading = false
    public var toolchainError: String?

    public var selectedDiagnoseProject: String?
    public var diagnoseReport: DiagnoseReport?

    public var selectedHistoryProject: String?
    public var historyPlans: [ChangePlanSummary] = []
    public var historyStatusMessage: String?
    public var selectedPlanDetail: HistoryShowResponse?
    public var restorePreview: RestorePreviewResponse?

    public var logLines: [String] = []

    public var inFlightCount = 0
    public var isLoading: Bool { inFlightCount > 0 }
    public var statusBanner: BannerMessage?

    private var refreshToken = 0
    private var toolchainToken = 0
    private var diagnoseToken = 0
    private var historyToken = 0

    public struct BannerMessage: Identifiable, Equatable {
        public let id = UUID()
        public let isError: Bool
        public let text: String
    }

    public init() {
        discoverInstallations()
    }

    private var cli: BridgeCLI? {
        selectedInstallation.map { BridgeCLI(bridgeURL: $0.bridgeURL) }
    }

    public func discoverInstallations() {
        let found = BridgePrefixDiscovery.discover()
        installations = found
        if let current = selectedInstallation, found.contains(current) {
            return
        }
        selectedInstallation = found.first(where: { $0.version == "0.8.1" }) ?? found.first
    }

    public func selectInstallation(_ install: BridgeInstallation) {
        selectedInstallation = install
        refreshToken += 1
        toolchainToken += 1
        diagnoseToken += 1
        historyToken += 1
        doctor = nil
        connectorCommand = nil
        projects = []
        tasksByProject = [:]
        selectedTaskProject = nil
        lastScan = nil
        toolchain = nil
        toolchainLoading = false
        toolchainError = nil
        selectedDiagnoseProject = nil
        diagnoseReport = nil
        selectedHistoryProject = nil
        historyPlans = []
        historyStatusMessage = nil
        selectedPlanDetail = nil
        restorePreview = nil
        logLines = []
        Task { _ = await refreshAll() }
    }

    public func setBanner(_ text: String, isError: Bool = false) {
        statusBanner = BannerMessage(isError: isError, text: text)
    }

    public func clearBanner() {
        statusBanner = nil
    }

    @discardableResult
    public func refreshAll() async -> Bool {
        guard let cli else {
            setBanner("未在本机找到可用的 Gemini Bridge v0.7.0+ 安装目录（~/.local/share/gemini-bridge-local-v*）。", isError: true)
            return false
        }
        refreshToken += 1
        let myToken = refreshToken
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let doc = try await cli.doctor()
            guard myToken == refreshToken else { return false }
            doctor = doc
            if doc.projects > 0 && !doc.profile.hasSuffix("-personal-edit") {
                projects = []
                tasksByProject = [:]
                setBanner("当前安装处于非个人编辑模式（\(doc.profile)），图形化管理工具仅支持 Personal Edit Mode。", isError: true)
                return false
            }

            async let projTask = cli.projectsDetail()
            async let cmdTask = cli.commandPath()
            async let taskListTask = cli.taskList()

            let projResp = try await projTask
            let cmd = try? await cmdTask
            let tasksResp = try await taskListTask
            guard myToken == refreshToken else { return false }

            connectorCommand = cmd ?? selectedInstallation?.geminiURL.path
            let list = projResp.projects.map { (name, info) in
                ProjectInfo(
                    name: name,
                    path: info.path,
                    editable: info.editable,
                    isDefault: projResp.defaultProject == name,
                    generation: info.generation,
                    tasksTotal: info.tasksTotal,
                    tasksEnabled: info.tasksEnabled
                )
            }.sorted { lhs, rhs in
                if lhs.isDefault != rhs.isDefault { return lhs.isDefault }
                return lhs.name < rhs.name
            }
            projects = list
            tasksByProject = tasksResp.projects

            let defaultName = projResp.defaultProject ?? list.first?.name
            if selectedTaskProject == nil || !list.contains(where: { $0.name == selectedTaskProject }) {
                selectedTaskProject = defaultName
            }
            if selectedDiagnoseProject == nil || !list.contains(where: { $0.name == selectedDiagnoseProject }) {
                selectedDiagnoseProject = defaultName
            }
            let editableFirst = list.first(where: { $0.editable })?.name
            if selectedHistoryProject == nil || !list.contains(where: { $0.name == selectedHistoryProject && $0.editable }) {
                selectedHistoryProject = editableFirst
            }
            if BridgePrefixDiscovery.compareVersions(doc.localVersion, "0.8.0") != .orderedAscending {
                let targetProj = selectedTaskProject
                Task { await self.loadToolchain(project: targetProj) }
            } else {
                toolchain = nil
                toolchainError = nil
            }
            return true
        } catch {
            if myToken == refreshToken {
                setBanner(error.localizedDescription, isError: true)
            }
            return false
        }
    }

    public func toggleConnector() async {
        guard let cli, let doctor else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let target = !doctor.enabled
            try await cli.setEnabled(target)
            if await refreshAll() {
                setBanner(target ? "连接器已开启，Gemini Mac 现在可以连接。" : "连接器已暂停，Gemini Mac 暂时无法访问项目。")
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func addProject(
        url: URL,
        name: String,
        editable: Bool,
        makeDefault: Bool,
        scanTasks: Bool
    ) async -> String? {
        guard let cli else { return "未检测到可用的 Bridge 安装。" }
        let started = url.startAccessingSecurityScopedResource()
        defer {
            if started { url.stopAccessingSecurityScopedResource() }
        }
        let realPath = url.standardizedFileURL.resolvingSymlinksInPath().path
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            try await cli.addProject(
                path: realPath,
                name: name,
                editable: editable,
                makeDefault: makeDefault,
                scanTasks: scanTasks
            )
            if await refreshAll() {
                selectedTaskProject = name
                selectedDiagnoseProject = name
                setBanner("已添加项目「\(name)」。")
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    public func removeProject(name: String) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            try await cli.removeProject(name: name)
            if await refreshAll() {
                setBanner("已移除项目「\(name)」（本机文件夹与代码未受影响）。")
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func setDefaultProject(name: String) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let res = try await cli.setDefaultProject(name: name)
            if res.status == "ok" {
                if await refreshAll() {
                    setBanner("已将「\(name)」设为默认项目。")
                }
            } else {
                setBanner(res.zhMessage ?? "设置默认项目失败。", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func setProjectEditable(name: String, editable: Bool) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let res = try await cli.setProjectEditable(name: name, editable: editable)
            if res.status == "ok" {
                if await refreshAll() {
                    let modeLabel = editable ? "允许编辑" : "只读"
                    let extra = (res.disabledTasks?.isEmpty == false)
                        ? "，并自动停用了 \(res.disabledTasks!.count) 条 task 档命令"
                        : ""
                    setBanner("项目「\(name)」已切换为\(modeLabel)\(extra)。")
                }
            } else {
                setBanner(res.zhMessage ?? "切换编辑模式失败。", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func loadToolchain(project: String?) async {
        guard let cli else { return }
        if let version = selectedInstallation?.version,
           BridgePrefixDiscovery.compareVersions(version, "0.8.0") == .orderedAscending {
            toolchain = nil
            toolchainLoading = false
            toolchainError = nil
            return
        }
        if toolchain?.project != project {
            toolchain = nil
        }
        toolchainToken += 1
        let myToken = toolchainToken
        toolchainLoading = true
        toolchainError = nil
        do {
            let report = try await cli.toolchain(project: project)
            guard myToken == toolchainToken else { return }
            toolchain = report
            toolchainLoading = false
        } catch {
            guard myToken == toolchainToken else { return }
            toolchain = nil
            toolchainError = error.localizedDescription
            toolchainLoading = false
        }
    }

    public func scanTasks(project: String) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.taskScan(project: project, apply: false)
            if selectedTaskProject == project {
                lastScan = resp
                let count = resp.recommended?.count ?? 0
                setBanner(count > 0 ? "扫描完成，发现 \(count) 条可推荐的安全预设命令。" : "扫描完成，暂未发现可直接推荐的预设命令。")
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func applyAllScanned(project: String, checksOnly: Bool = false) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.taskScan(project: project, apply: true, checksOnly: checksOnly)
            if await refreshAll() {
                lastScan = nil
                let enabledCount = resp.addedEnabled?.count ?? resp.added?.count ?? 0
                let disabledCount = resp.addedDisabled?.count ?? 0
                if disabledCount > 0 {
                    setBanner("已启用 \(enabledCount) 条命令，并登记 \(disabledCount) 条默认关闭的外部/压测命令（立刻生效，无需重启 Gemini Mac）。")
                } else {
                    setBanner("已一键启用 \(enabledCount) 条推荐命令（立刻生效，无需重启 Gemini Mac）。")
                }
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func addTask(
        project: String,
        taskID: String,
        argv: [String],
        tier: String = "auto",
        title: String? = nil,
        description: String? = nil,
        allowTarget: String? = nil,
        timeout: Int = 120,
        assumeYes: Bool = false
    ) async -> (response: TaskMutationResponse?, error: String?) {
        guard let cli else { return (nil, "未检测到可用的 Bridge 安装。") }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.taskAdd(
                project: project,
                taskID: taskID,
                argv: argv,
                tier: tier,
                title: title,
                description: description,
                allowTarget: allowTarget,
                timeout: timeout,
                assumeYes: assumeYes
            )
            if resp.status == "ok" {
                if await refreshAll() {
                    setBanner(resp.zhMessage ?? "命令已登记，立刻生效。")
                }
            }
            return (resp, nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    public func toggleTask(project: String, taskID: String, enabled: Bool) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.taskSetEnabled(project: project, taskID: taskID, enabled: enabled)
            if resp.status == "ok" {
                if await refreshAll() {
                    setBanner(resp.zhMessage ?? "已更新命令状态。")
                }
            } else {
                setBanner(resp.zhMessage ?? "更新命令状态失败。", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func removeTask(project: String, taskID: String) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.taskRemove(project: project, taskID: taskID)
            if resp.status == "ok" {
                if await refreshAll() {
                    setBanner(resp.zhMessage ?? "已移除命令「\(taskID)」。")
                }
            } else {
                setBanner(resp.zhMessage ?? "移除命令失败。", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func runDiagnose(project: String, categories: [String]) async {
        guard let cli else { return }
        diagnoseToken += 1
        let myToken = diagnoseToken
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let report = try await cli.diagnose(project: project, categories: categories)
            guard myToken == diagnoseToken, selectedDiagnoseProject == project else { return }
            diagnoseReport = report
        } catch {
            if myToken == diagnoseToken {
                setBanner(error.localizedDescription, isError: true)
            }
        }
    }

    public func loadHistory(project: String) async {
        guard let cli else { return }
        historyToken += 1
        let myToken = historyToken
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        selectedPlanDetail = nil
        restorePreview = nil
        do {
            let resp = try await cli.changesList(project: project)
            guard myToken == historyToken, selectedHistoryProject == project else { return }
            if resp.status == "ok" {
                historyPlans = resp.plans ?? []
                historyStatusMessage = historyPlans.isEmpty ? "该项目暂无修改记录。" : nil
            } else if resp.reason == "session_busy" {
                historyPlans = []
                historyStatusMessage = "该项目当前正在被 Gemini Mac 会话占用，断开连接后可查看完整修改历史。"
            } else {
                historyPlans = []
                historyStatusMessage = "无法加载修改历史（\(resp.reason ?? resp.status)）。"
            }
        } catch {
            if myToken == historyToken {
                historyStatusMessage = error.localizedDescription
            }
        }
    }

    public func loadPlanDetail(project: String, planID: String) async {
        guard let cli else { return }
        restorePreview = nil
        do {
            let detail = try await cli.changesShow(project: project, planID: planID)
            guard selectedHistoryProject == project else { return }
            selectedPlanDetail = detail
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func loadRestorePreview(project: String, planID: String, index: Int) async {
        guard let cli else { return }
        do {
            let preview = try await cli.restorePreview(project: project, planID: planID, index: index)
            guard selectedHistoryProject == project else { return }
            restorePreview = preview
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func pruneHistory(project: String) async {
        guard let cli else { return }
        inFlightCount += 1
        defer { inFlightCount = max(0, inFlightCount - 1) }
        do {
            let resp = try await cli.changesPrune(project: project)
            if resp.status == "ok" {
                await loadHistory(project: project)
                setBanner("已清理项目「\(project)」的旧修改记录。")
            } else if resp.reason == "session_busy" {
                setBanner("请先断开 Gemini Mac 连接后再清理修改历史。", isError: true)
            } else {
                setBanner("清理失败：\(resp.reason ?? resp.status)", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func loadLogs() async {
        guard let cli else { return }
        do {
            let resp = try await cli.logs(tail: 120)
            if resp.status == "ok" {
                logLines = resp.lines
            } else {
                logLines = []
                setBanner(resp.zhMessage ?? "无法读取连接日志。", isError: true)
            }
        } catch {
            setBanner(error.localizedDescription, isError: true)
        }
    }

    public func copyToClipboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }

    public func revealInFinder(path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }
}
