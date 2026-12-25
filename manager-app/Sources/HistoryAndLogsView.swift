import SwiftUI

struct HistoryAndLogsView: View {
    let store: BridgeStore
    @State private var tab = 0
    @State private var copiedLogs = false
    @State private var copyLogToken = 0
    @State private var confirmPrune = false

    private var editableProjects: [ProjectInfo] {
        store.projects.filter(\.editable)
    }

    private var activeProject: String? {
        store.selectedHistoryProject ?? editableProjects.first?.name
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Picker("视图", selection: $tab) {
                    Text("修改历史与恢复预览").tag(0)
                    Text("连接与诊断日志").tag(1)
                }
                .pickerStyle(.segmented)
                .frame(width: 300)
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            Divider()

            if tab == 0 {
                historyPane
            } else {
                logsPane
            }
        }
        .navigationTitle("历史与日志")
        .task(id: "\(tab)|\(activeProject ?? "")") {
            if tab == 1 {
                await store.loadLogs()
            } else if let project = activeProject {
                await store.loadHistory(project: project)
            }
        }
        .alert("清理旧修改历史？", isPresented: $confirmPrune) {
            Button("取消", role: .cancel) {}
            Button("确认清理", role: .destructive) {
                if let project = activeProject {
                    Task { await store.pruneHistory(project: project) }
                }
            }
        } message: {
            Text("将清空该项目在 Bridge 中保存的历史记录与临时备份，不会改动你项目文件夹里的当前代码。请先断开 Gemini Mac 连接。")
        }
    }

    private var historyPane: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Picker("可编辑项目", selection: Binding(
                    get: { activeProject },
                    set: {
                        store.selectedHistoryProject = $0
                        if let p = $0 { Task { await store.loadHistory(project: p) } }
                    }
                )) {
                    ForEach(editableProjects) { p in
                        Text(p.name).tag(Optional(p.name))
                    }
                }
                .frame(maxWidth: 240)
                .disabled(editableProjects.isEmpty)

                Button {
                    if let p = activeProject { Task { await store.loadHistory(project: p) } }
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .disabled(activeProject == nil || store.isLoading)

                Spacer()

                Button(role: .destructive) {
                    confirmPrune = true
                } label: {
                    Label("清理历史", systemImage: "trash")
                }
                .disabled(activeProject == nil || store.historyPlans.isEmpty || store.isLoading)
            }

            if editableProjects.isEmpty {
                ContentUnavailableView(
                    "暂无可编辑项目",
                    systemImage: "clock.arrow.circlepath",
                    description: Text("只读项目不会产生修改计划。")
                )
            } else if let msg = store.historyStatusMessage {
                Text(msg)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
            } else {
                HSplitView {
                    List(store.historyPlans) { plan in
                        let isSelected = store.selectedPlanDetail?.planID == plan.planID
                        Button {
                            if let p = activeProject {
                                Task { await store.loadPlanDetail(project: p, planID: plan.planID) }
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(verbatim: String(plan.planID.prefix(12)))
                                    .font(.system(.subheadline, design: .monospaced).bold())
                                HStack {
                                    BadgePill(text: plan.planState, color: plan.planState == "closed" ? .gray : .blue)
                                    Text("已校验 \(plan.verifiedCount)/\(plan.stepCount)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 3)
                            .padding(.horizontal, 6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(isSelected ? Color.accentColor.opacity(0.14) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                        }
                        .buttonStyle(.plain)
                    }
                    .frame(minWidth: 220, maxWidth: 280)

                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            if let detail = store.selectedPlanDetail, let project = activeProject {
                                if detail.status != "ok" {
                                    Text(detail.reason == "session_busy"
                                         ? "该项目当前正在被 Gemini Mac 会话占用，请断开后再查看步骤详情。"
                                         : "无法加载计划详情（\(detail.reason ?? detail.status)）。")
                                        .foregroundStyle(.orange)
                                } else if let planID = detail.planID {
                                    Text("计划详情：\(planID.prefix(12))（\(detail.planState ?? detail.status)）")
                                        .font(.headline)
                                    ForEach(detail.items ?? []) { item in
                                        HStack {
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text("#\(item.index) · \(item.kind ?? "step") · \(item.path ?? "-")")
                                                    .font(.system(.subheadline, design: .monospaced))
                                                Text("状态：\(item.stage ?? item.status ?? "-")")
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            if item.kind == "patch" {
                                                Button("预览回退差异") {
                                                    Task { await store.loadRestorePreview(project: project, planID: planID, index: item.index) }
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                            }
                                        }
                                        .padding(10)
                                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                                    }
                                }
                            } else {
                                Text("从左侧选择一条修改计划查看详情。")
                                    .foregroundStyle(.secondary)
                            }

                            if let preview = store.restorePreview {
                                Divider()
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack {
                                        Label("只读逆向差异预览（不会覆盖硬盘文件）", systemImage: "eye")
                                            .font(.headline)
                                        Spacer()
                                    }
                                    if let diff = preview.diff {
                                        ScrollView([.horizontal, .vertical]) {
                                            Text(verbatim: diff)
                                                .font(.system(.caption, design: .monospaced))
                                                .textSelection(.enabled)
                                                .padding(10)
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                        }
                                        .frame(minHeight: 160)
                                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                                    } else {
                                        Text("无法生成预览：\(preview.reason ?? preview.status)")
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                        .padding(16)
                    }
                    .frame(minWidth: 360)
                }
            }
        }
        .padding(20)
    }

    private var logsPane: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("已自动脱敏：本机路径与密钥不会明文显示", systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    Task { await store.loadLogs() }
                } label: {
                    Label("刷新日志", systemImage: "arrow.clockwise")
                }
                Button {
                    store.copyToClipboard(store.logLines.joined(separator: "\n"))
                    copiedLogs = true
                    copyLogToken += 1
                    let token = copyLogToken
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        if copyLogToken == token { copiedLogs = false }
                    }
                } label: {
                    Label(copiedLogs ? "已复制" : "复制日志", systemImage: copiedLogs ? "checkmark" : "doc.on.doc")
                }
                .disabled(store.logLines.isEmpty)
            }

            if store.logLines.isEmpty {
                ContentUnavailableView(
                    "暂无连接日志",
                    systemImage: "doc.text",
                    description: Text("当 Gemini Mac 连接过 Bridge 后，脱敏后的诊断日志会显示在这里。")
                )
            } else {
                ScrollView([.horizontal, .vertical]) {
                    Text(verbatim: store.logLines.joined(separator: "\n"))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .topLeading)
                        .padding(12)
                }
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(20)
    }
}
