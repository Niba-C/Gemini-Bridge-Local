import SwiftUI

struct TasksView: View {
    let store: BridgeStore
    @State private var showAddSheet = false
    @State private var taskToRemove: PresetTask?
    @State private var recToEnable: ScannedRecommendation?

    private var activeProject: String? {
        store.selectedTaskProject ?? store.projects.first?.name
    }

    private var activeTasks: [PresetTask] {
        guard let project = activeProject else { return [] }
        return store.tasksByProject[project] ?? []
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerBar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if let ver = store.selectedInstallation?.version,
                       BridgePrefixDiscovery.compareVersions(ver, "0.8.0") != .orderedAscending {
                        toolchainCard
                    }
                    if let project = activeProject {
                        if let scan = store.lastScan, scan.project == project || scan.project == nil {
                            scanResultsCard(project: project, scan: scan)
                        }
                        registeredTasksSection(project: project)
                    } else {
                        ContentUnavailableView(
                            "暂无已登记项目",
                            systemImage: "terminal",
                            description: Text("请先在「项目管理」中添加一个本地项目。")
                        )
                    }
                }
                .padding(20)
            }
        }
        .navigationTitle("白名单命令")
        .onChange(of: activeProject) { _, newProj in
            if let version = store.selectedInstallation?.version,
               BridgePrefixDiscovery.compareVersions(version, "0.8.0") != .orderedAscending {
                Task { await store.loadToolchain(project: newProj) }
            }
        }
        .sheet(isPresented: $showAddSheet) {
            if let project = activeProject {
                AddTaskSheet(store: store, project: project, isPresented: $showAddSheet)
            }
        }
        .alert(
            "删除白名单命令？",
            isPresented: Binding(
                get: { taskToRemove != nil },
                set: { if !$0 { taskToRemove = nil } }
            ),
            presenting: taskToRemove
        ) { task in
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) {
                if let project = activeProject {
                    Task { await store.removeTask(project: project, taskID: task.id) }
                }
            }
        } message: { task in
            Text("确定移除「\(task.id)」吗？移除后 Gemini 将无法再运行该命令。")
        }
        .confirmationDialog(
            "手动启用外部/压测脚本？",
            isPresented: Binding(
                get: { recToEnable != nil },
                set: { if !$0 { recToEnable = nil } }
            ),
            titleVisibility: .visible,
            presenting: recToEnable
        ) { rec in
            Button("确认启用「\(rec.id)」") {
                if let project = activeProject {
                    Task { await enableScannedRecommendation(project: project, rec: rec) }
                }
            }
            Button("取消", role: .cancel) {}
        } message: { rec in
            Text("「\(rec.id)」属于外部联调或长耗时压测脚本（默认关闭）。确认立即启用并允许 Gemini 在确认后运行吗？")
        }
    }

    private func enableScannedRecommendation(project: String, rec: ScannedRecommendation) async {
        guard let argv = rec.argv, !argv.isEmpty else { return }
        let allowTarget: String? = (rec.targetPathMode == "optional_file" || rec.targetPathMode == "file")
            ? "file"
            : ((rec.targetPathMode == "optional_file_or_dir" || rec.targetPathMode == "path") ? "path" : nil)
        let outcome = await store.addTask(
            project: project,
            taskID: rec.id,
            argv: argv,
            tier: rec.tier,
            title: rec.title,
            description: rec.description,
            allowTarget: allowTarget,
            timeout: rec.timeoutSeconds ?? 120,
            assumeYes: rec.riskLevel != "LOW"
        )
        if let err = outcome.error {
            store.setBanner(err, isError: true)
        } else if let resp = outcome.response, resp.status != "ok" {
            store.setBanner(resp.zhMessage ?? "未能启用「\(rec.id)」（\(resp.reason ?? resp.status)）。", isError: true)
        }
    }

    private var headerBar: some View {
        HStack(spacing: 12) {
            Picker("项目", selection: Binding(
                get: { activeProject },
                set: {
                    store.selectedTaskProject = $0
                    store.lastScan = nil
                }
            )) {
                ForEach(store.projects) { p in
                    Text(p.name).tag(Optional(p.name))
                }
            }
            .frame(maxWidth: 220)

            Label("支持热更新：登记或开关后立刻生效，无需重启 Gemini Mac", systemImage: "bolt.fill")
                .font(.caption)
                .foregroundStyle(.secondary)

            Spacer()

            Button {
                if let project = activeProject {
                    Task { await store.scanTasks(project: project) }
                }
            } label: {
                Label("自动扫描推荐命令", systemImage: "sparkle.magnifyingglass")
            }
            .disabled(activeProject == nil || store.isLoading)

            Button {
                showAddSheet = true
            } label: {
                Label("新增命令", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .disabled(activeProject == nil)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }

    private var toolchainCard: some View {
        let matched = (store.toolchain?.project == activeProject) ? store.toolchain : nil
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(
                    matched.map { "本机已识别工具链（\($0.runtimes.count)）" } ?? "本机工具链",
                    systemImage: "cpu"
                )
                .font(.headline)
                if let pm = matched?.packageManager?.detected {
                    BadgePill(text: "PM: \(pm)", color: .indigo)
                }
                if store.toolchainLoading {
                    ProgressView()
                        .controlSize(.small)
                }
                Spacer()
                Button {
                    Task { await store.loadToolchain(project: activeProject) }
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .controlSize(.small)
                .disabled(store.toolchainLoading)
            }
            if let err = store.toolchainError {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(verbatim: "探测失败：\(err)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("重试") {
                        Task { await store.loadToolchain(project: activeProject) }
                    }
                    .controlSize(.small)
                    .disabled(store.toolchainLoading)
                }
            } else if let tc = matched {
                if tc.runtimes.isEmpty {
                    Text("未检测到常见开发工具。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 8)], alignment: .leading, spacing: 8) {
                        ForEach(tc.runtimes) { rt in
                            HStack(spacing: 6) {
                                Image(systemName: rt.source == "version_manager" ? "sparkles" : (rt.source == "node_modules" || rt.source == "project_venv" ? "folder.fill" : "wrench"))
                                    .font(.caption2)
                                    .foregroundStyle(rt.source == "version_manager" ? .purple : .secondary)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(rt.name)
                                        .font(.caption.weight(.semibold))
                                        .lineLimit(1)
                                    Text(rt.version ?? rt.source)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                            .help("\(rt.name) [\(rt.source)]: \(rt.path)")
                        }
                    }
                }
            } else {
                Text("正在探测本机开发工具链…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    private func scanResultsCard(project: String, scan: TaskScanResponse) -> some View {
        let recs = scan.recommended ?? []
        let skipped = scan.skipped ?? []
        let stacks = (scan.detectedStacks ?? []).joined(separator: " / ")
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("自动扫描推荐结果")
                        .font(.headline)
                    Text(stacks.isEmpty ? "未识别特定语言" : "识别技术栈：\(stacks)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if !recs.isEmpty {
                    let hasDefaultDisabled = recs.contains(where: { $0.defaultEnabled == false })
                    Button(hasDefaultDisabled ? "一键应用推荐" : "一键全部启用") {
                        Task { await store.applyAllScanned(project: project) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isLoading)
                }
                Button("关闭") { store.lastScan = nil }
            }

            if recs.isEmpty {
                Text("未发现可直接推荐的安全命令。你也可以点击右上角「新增命令」手动登记。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(recs) { rec in
                    HStack(alignment: .top, spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(rec.riskLevel == "LOW" ? "🟢" : "🟡")
                                Text(rec.id).font(.headline)
                                Text(rec.title).font(.subheadline).foregroundStyle(.secondary)
                                BadgePill(text: rec.tier == "check" ? "只读检查" : "本地任务", color: rec.tier == "check" ? .blue : .orange)
                                if rec.defaultEnabled == false {
                                    BadgePill(text: "默认关闭", color: .secondary)
                                }
                                if let mode = rec.targetPathMode, mode != "none" {
                                    BadgePill(text: "支持单文件", color: .teal)
                                }
                            }
                            Text(verbatim: rec.commandSummary)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                            Text(rec.description)
                                .font(.caption)
                        }
                        Spacer()
                        if let argv = rec.argv, !argv.isEmpty {
                            Button(rec.defaultEnabled == false ? "手动启用" : "启用") {
                                if rec.defaultEnabled == false {
                                    recToEnable = rec
                                } else {
                                    Task { await enableScannedRecommendation(project: project, rec: rec) }
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(store.isLoading)
                        }
                    }
                    .padding(10)
                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            if !skipped.isEmpty {
                DisclosureGroup("已自动跳过 \(skipped.count) 条不安全或常驻命令") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(skipped) { item in
                            Text("🛡 \(item.taskID) (\(item.command))：\(item.reason)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption)
            }
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    private func registeredTasksSection(project: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("已登记的白名单命令（\(activeTasks.count)）")
                .font(.headline)
            if activeTasks.isEmpty {
                VStack(spacing: 8) {
                    Text("该项目还没有登记任何白名单命令。")
                        .foregroundStyle(.secondary)
                    Button("立刻自动扫描推荐") {
                        Task { await store.scanTasks(project: project) }
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(32)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            } else {
                ForEach(activeTasks) { task in
                    HStack(alignment: .center, spacing: 12) {
                        Toggle("", isOn: Binding(
                            get: { task.enabled },
                            set: { newVal in
                                Task { await store.toggleTask(project: project, taskID: task.id, enabled: newVal) }
                            }
                        ))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .disabled(store.isLoading)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(task.id).font(.headline)
                                BadgePill(
                                    text: task.tier == "check" ? "只读 check" : "执行 task",
                                    color: task.tier == "check" ? .blue : .orange
                                )
                                if let risk = task.riskLevel {
                                    BadgePill(text: risk == "LOW" ? "🟢 低风险" : "🟡 中风险", color: risk == "LOW" ? .green : .yellow)
                                }
                                if let mode = task.targetPathMode, mode != "none" {
                                    BadgePill(text: "支持单文件", color: .teal)
                                }
                                if !task.enabled {
                                    BadgePill(text: "已停用", color: .gray)
                                }
                            }
                            Text(task.title).font(.subheadline)
                            Text(verbatim: task.argv.joined(separator: " "))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            taskToRemove = task
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .accessibilityLabel("删除命令")
                        .disabled(store.isLoading)
                    }
                    .padding(14)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
                }
            }
        }
    }
}

private struct AddTaskSheet: View {
    let store: BridgeStore
    let project: String
    @Binding var isPresented: Bool

    @State private var taskID = ""
    @State private var commandText = ""
    @State private var tier = "auto"
    @State private var timeout = 120
    @State private var feedback: TaskMutationResponse?
    @State private var parseError: String?
    @State private var pendingArgv: [String]?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("为「\(project)」新增白名单命令")
                .font(.title2.bold())
            Text("Bridge 内置安全门禁会自动评估风险：只读检查自动放行，本地脚本/构建会先请你确认，任意 Shell 与联网装包命令一律拦截。")
                .font(.callout)
                .foregroundStyle(.secondary)

            Form {
                TextField("命令代号（如 test、preview、lint）", text: $taskID)
                TextField("要执行的命令（如 python3 scripts/preview_order.py）", text: $commandText)
                    .font(.system(.body, design: .monospaced))
                Picker("权限档位", selection: $tier) {
                    Text("自动判断（推荐）").tag("auto")
                    Text("只读检查（check）").tag("check")
                    Text("本地执行/构建（task）").tag("task")
                }
                Stepper("超时时间：\(timeout) 秒", value: $timeout, in: 5...300, step: 5)
            }
            .formStyle(.grouped)

            if let parseError {
                Text(parseError).font(.callout).foregroundStyle(.red)
            }

            if let feedback {
                VStack(alignment: .leading, spacing: 8) {
                    let isBlocked = feedback.status == "blocked" || feedback.status == "rejected"
                    Label(feedback.zhMessage ?? feedback.status, systemImage: isBlocked ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(isBlocked ? .red : .orange)
                    if feedback.status == "confirmation_required", let argv = pendingArgv {
                        Button("我已了解风险，确认登记") {
                            Task { await submit(argv: argv, assumeYes: true) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((feedback.status == "confirmation_required" ? Color.orange : Color.red).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            }

            HStack {
                Spacer()
                Button("取消") { isPresented = false }
                Button("安全检查并登记") {
                    validateAndSubmit()
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isLoading)
            }
        }
        .padding(20)
        .frame(width: 560, height: 430)
    }

    private func validateAndSubmit() {
        parseError = nil
        feedback = nil
        let tid = taskID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ProjectNameSanitizer.isValidTaskID(tid) else {
            parseError = "命令代号只能包含小写字母、数字、_ 和 -（1–48 位）。"
            return
        }
        do {
            let argv = try CommandLineSplitter.split(commandText)
            pendingArgv = argv
            Task { await submit(argv: argv, assumeYes: false) }
        } catch {
            parseError = error.localizedDescription
        }
    }

    private func submit(argv: [String], assumeYes: Bool) async {
        let tid = taskID.trimmingCharacters(in: .whitespacesAndNewlines)
        let outcome = await store.addTask(
            project: project,
            taskID: tid,
            argv: argv,
            tier: tier,
            timeout: timeout,
            assumeYes: assumeYes
        )
        if let err = outcome.error {
            parseError = err
        } else if let resp = outcome.response {
            if resp.status == "ok" {
                isPresented = false
            } else {
                feedback = resp
            }
        }
    }
}
