import SwiftUI

struct DaemonAndDCCView: View {
    let store: BridgeStore
    @State private var confirmUninstall = false
    @State private var runningOnly = false

    var body: some View {
        PanelPage(title: "会话与引擎", hint: "断开 MCP 后终端会话仍在本机继续。停止或重启 Daemon 会终止活动进程。") {
            Panel(title: "Aqua LaunchAgent", symbol: "gearshape.2") {
                HStack {
                    Tag(text: store.daemonUp ? "在线" : "离线", color: store.daemonUp ? .green : .secondary)
                    Spacer()
                    Button("安装") { store.perform(.daemon("install"), "LaunchAgent 已安装") }
                    Button("启动") { store.perform(.daemon("start"), "服务已启动") }.disabled(store.daemonUp)
                    Button("重启") { store.perform(.daemon("restart"), "服务已重启") }.disabled(!store.daemonUp)
                    Button("停止") { store.perform(.daemon("stop"), "服务已停止") }.disabled(!store.daemonUp)
                    Button("卸载", role: .destructive) { confirmUninstall = true }
                        .confirmationDialog("卸载 LaunchAgent", isPresented: $confirmUninstall) {
                            Button("停止服务并卸载", role: .destructive) { store.perform(.daemon("uninstall"), "已卸载 LaunchAgent") }
                        } message: { Text("当前版本的终端进程将会终止。登记与快照会保留。") }
                }
            }
            EditorPanel(store: store)
            HStack {
                Text("终端会话").font(.title3.weight(.semibold))
                Spacer()
                Toggle("仅运行中", isOn: $runningOnly)
                Button("终止全部", role: .destructive) { store.perform(.killAll, "全部会话已终止") }
                    .disabled(!store.sessions.contains(where: \.live))
            }
            let rows = store.sessions.filter { !runningOnly || $0.live }
            if rows.isEmpty {
                Text("暂无会话").foregroundStyle(.secondary)
            }
            LazyVStack(spacing: 10) {
                ForEach(rows) { item in SessionRow(store: store, item: item) }
            }
        }
        .task {
            while !Task.isCancelled {
                if !store.loading && !store.mutating {
                    await store.refreshSessions()
                }
                do { try await Task.sleep(for: .seconds(3)) } catch { return }
            }
        }
    }
}

private struct EditorPanel: View {
    let store: BridgeStore

    var body: some View {
        Panel(title: "编辑器热连", symbol: "cube.transparent") {
            if store.dccEnabled {
                if store.editors.isEmpty {
                    Text("暂无在线编辑器").foregroundStyle(.secondary)
                }
                ForEach(store.editors) { editor in
                    HStack {
                        Tag(text: editor.dcc.capitalized, color: .teal)
                        Text(editor.engineVersion ?? "")
                        Text(editor.workspace).fontWeight(.medium)
                        Spacer()
                        Text("PID \(String(editor.pid))").foregroundStyle(.secondary)
                    }
                }
                ForEach(store.companions) { row in
                    Divider()
                    Text(store.workspaces.first(where: { $0.name == row.id })?.title ?? row.id)
                        .fontWeight(.medium)
                    PluginControls(store: store, row: row, item: row.blender, name: "blender")
                    PluginControls(store: store, row: row, item: row.unreal, name: "unreal")
                }
                if let command = store.pluginCommand {
                    Text(command).textSelection(.enabled).font(.system(.callout, design: .monospaced))
                    Button("复制启动命令") { store.copy(command, name: "Blender 启动命令") }
                }
            } else {
                Text("在“工具模块”开启 3D / DCC 后，可以为可写工作区安装伴侣插件。").foregroundStyle(.secondary)
            }
        }
    }
}

private struct PluginControls: View {
    let store: BridgeStore
    let row: CompanionReport.Row
    let item: Companion
    let name: String

    var body: some View {
        HStack {
            Text(name.capitalized).frame(width: 68, alignment: .leading)
            Tag(text: item.badge, color: item.userScriptConflict || item.needsUpgrade ? .orange : item.installed ? .green : .secondary)
                .help(item.path)
            Spacer()
            if name == "blender" && item.installed {
                Button("启动 Blender") { store.perform(.launchBlender(row.workspace), "已请求启动 Blender") }
                    .disabled(item.command == nil || item.needsUpgrade)
            }
            if !item.installed || item.needsUpgrade {
                Button(item.needsRepair == true ? "修复" : item.needsUpgrade ? "升级" : "安装") {
                    store.perform(.plugin(row.workspace, name, true), "已安装伴侣，请重启编辑器或重新挂载")
                }
            }
            if item.installed {
                Button("卸载", role: .destructive) { store.perform(.plugin(row.workspace, name, false), "已卸载伴侣") }
            }
        }.disabled(store.paused || row.access != .workspace || item.userScriptConflict)
    }
}

private struct SessionRow: View {
    let store: BridgeStore
    let item: AgentSessionSummary
    @State private var input = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text(item.workspace).font(.headline)
                Tag(text: item.title, color: item.live ? .blue : (item.status == "failed" || item.status == "sandbox_blocked") ? .orange : .secondary)
                if let badge = item.sandboxBadge {
                    Tag(text: badge, color: item.sandboxLevel == "L3" ? .red : item.sandboxLevel == "L2" ? .orange : .teal)
                }
                if item.pty { Tag(text: "PTY", color: .teal) }
                if item.isDaemon { Tag(text: "Daemon", color: .indigo) }
                Spacer()
                Text("\(item.durationSeconds, specifier: "%.1f") 秒").monospacedDigit()
                if let code = item.exitCode { Text("退出码 \(code)").foregroundStyle(.secondary) }
                Button(store.session?.id == item.id ? "收起" : "查看输出") {
                    if store.session?.id == item.id { store.hideSession() }
                    else { Task { await store.showSession(item.id) } }
                }
                if item.live {
                    Button("终止", role: .destructive) { store.perform(.kill(item.id), "会话已终止") }
                }
            }
            Text(item.commandPreview).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            if let warn = item.sandboxWarning, !warn.isEmpty {
                Label(warn, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.orange)
            }
            if item.sandboxBlocked == true, let viols = item.sandboxViolations, !viols.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("沙箱拦截归因（\(viols.count) 条）：").font(.caption.weight(.medium)).foregroundStyle(.orange)
                    ForEach(viols.prefix(3)) { v in
                        Text("• [\(v.source)] \(v.operation) \(v.target)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle)
                    }
                    if let sug = item.suggestedElevation, !sug.target.isEmpty {
                        Text("最小提权建议：\(sug.level) \(sug.scopeType) → \(sug.target)")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(sug.level == "L3" ? .red : .blue)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }
            if let selected = store.session, selected.id == item.id {
                HStack {
                    Picker("输出行数", selection: Binding(get: { store.outputLines }, set: { value in
                        store.outputLines = value
                        Task { await store.showSession(item.id) }
                    })) {
                        ForEach([80,250,1000], id: \.self) { Text("\($0) 行").tag($0) }
                    }.pickerStyle(.segmented).fixedSize()
                    Spacer()
                    Button("复制输出") { store.copy(selected.output ?? "", name: "终端输出") }
                }
                ConsoleText(text: selected.output ?? "")
                if item.live && store.workspaces.first(where: { $0.name == item.workspace })?.access == .workspace {
                    HStack {
                        TextField("发送到交互终端", text: $input).textFieldStyle(.roundedBorder).onSubmit(send)
                        Button("发送", action: send)
                        if item.pty {
                            Button("Ctrl+C") { store.perform(.input(item.id, "\u{03}", false), "已发送 Ctrl+C") }
                        }
                    }.disabled(store.paused)
                }
            }
        }
        .padding(16).background(.background, in: RoundedRectangle(cornerRadius: 12))
    }

    private func send() {
        store.perform(.input(item.id, input, true), "已发送输入")
        input = ""
    }
}
