import SwiftUI

private struct PairingDraft: Identifiable {
    let id = UUID()
    let existing: RemoteHostSummary?
}

struct RemoteHostsView: View {
    let store: BridgeStore
    @State private var pairingDraft: PairingDraft?
    @State private var hostToRemove: RemoteHostSummary?

    var body: some View {
        PanelPage(
            title: "远端主机",
            hint: "通过进程内 SSHv2 + 双密钥分权 + 指纹锁定协同局域网 Windows / Linux 算力机（零本机监听端口，无任意远端 Shell）。"
        ) {
            Panel(title: "模块与紧急熔断", symbol: "server.rack") {
                HStack(spacing: 12) {
                    Toggle("启用远端 SSH 模块（6 个工具）", isOn: Binding(
                        get: { store.remoteEnabled },
                        set: { value in store.perform(.remoteModule(value), value ? "已启用远端 SSH 模块" : "已停用远端 SSH 模块") }
                    ))
                    .toggleStyle(.switch)
                    Spacer()
                    Button("添加远端主机", systemImage: "plus.circle.fill") {
                        pairingDraft = PairingDraft(existing: nil)
                    }
                    .buttonStyle(.borderedProminent)
                    Button("紧急切断远端", systemImage: "bolt.shield.fill", role: .destructive) {
                        store.performUrgent(.remoteKill(nil), "已切断全部远端主机连接并吊销远端租约")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                }
                if let summary = store.remoteSummary {
                    HStack(spacing: 10) {
                        Tag(text: "主机 \(summary.hostCount)", color: .blue)
                        Tag(text: "活跃租约 \(summary.activeRemoteLeases)", color: summary.activeRemoteLeases > 0 ? .teal : .secondary)
                        Tag(text: "运行任务 \(summary.activeJobs)", color: summary.activeJobs > 0 ? .orange : .secondary)
                        if !summary.lockedHosts.isEmpty {
                            Tag(text: "已锁定 \(summary.lockedHosts.count)", color: .red)
                        }
                        Tag(
                            text: summary.failClosedWhenManagerOffline ? "离线 Fail-Closed" : "离线放行已关闭",
                            color: summary.failClosedWhenManagerOffline ? .green : .orange
                        )
                    }
                }
            }

            if store.remoteHosts.isEmpty {
                ContentUnavailableView(
                    "尚未绑定远端主机",
                    systemImage: "server.rack",
                    description: Text("点击“添加远端主机”运行三步配对向导：生成双密钥脚本 → 在算力机执行一次 → 粘回指纹配对码。")
                )
            } else {
                ForEach(store.remoteHosts) { host in
                    RemoteHostCard(
                        store: store,
                        host: host,
                        testReport: store.remoteTestResults[host.hostId],
                        onRepair: { pairingDraft = PairingDraft(existing: host) },
                        onRemove: { hostToRemove = host }
                    )
                }
            }

            if !store.activeRemoteLeases.isEmpty {
                Panel(title: "活跃远端租约", symbol: "key.horizontal") {
                    ForEach(store.activeRemoteLeases) { lease in
                        HStack(spacing: 10) {
                            Tag(text: lease.scopeTitle, color: .indigo)
                            Text(lease.target)
                                .font(.system(.callout, design: .monospaced))
                                .textSelection(.enabled)
                            Spacer()
                            TimelineView(.periodic(from: .now, by: 1)) { tick in
                                let left = max(0, Int(lease.expiresAt - tick.date.timeIntervalSince1970))
                                Text("\(left / 60):\(String(format: "%02d", left % 60))")
                                    .font(.caption)
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                            Button("吊销", role: .destructive) {
                                store.performUrgent(.sandboxRevoke(lease.leaseId), "已吊销远端租约")
                            }
                        }
                    }
                }
            }
        }
        .sheet(item: $pairingDraft) { draft in
            RemotePairingWizardSheet(store: store, existing: draft.existing)
        }
        .confirmationDialog(
            "移除远端主机",
            isPresented: Binding(
                get: { hostToRemove != nil },
                set: { if !$0 { hostToRemove = nil } }
            ),
            presenting: hostToRemove
        ) { host in
            Button("移除主机并删除密钥", role: .destructive) {
                store.perform(.remoteRemove(host.hostId, true), "已移除 \(host.hostId) 并删除本地私钥")
            }
            Button("仅移除配置（保留密钥）") {
                store.perform(.remoteRemove(host.hostId, false), "已移除 \(host.hostId) 配置")
            }
            Button("取消", role: .cancel) {}
        } message: { host in
            Text("将撤销 \(host.hostId) 的全部远端租约并从 hosts.json 移除。")
        }
    }
}

private struct RemoteHostCard: View {
    let store: BridgeStore
    let host: RemoteHostSummary
    let testReport: RemoteTestReport?
    let onRepair: () -> Void
    let onRemove: () -> Void

    var body: some View {
        Panel(title: host.displayName, symbol: host.osFamily == "windows" ? "desktopcomputer" : "terminal.fill") {
            HStack(spacing: 8) {
                Tag(text: host.hostId, color: .indigo)
                Tag(text: host.osFamily.uppercased(), color: .secondary)
                if host.locked {
                    Tag(text: "已锁定", color: .red)
                } else if host.enabled {
                    Tag(text: "就绪", color: .green)
                } else {
                    Tag(text: "已禁用", color: .orange)
                }
                if host.activeLeases > 0 {
                    Tag(text: "租约 \(host.activeLeases)", color: .teal)
                }
                Spacer()
                Button("安全自检") {
                    store.runRemoteSelfTest(host.hostId)
                }
                .disabled(!store.daemonUp)
                Button("重新配对", action: onRepair)
                if host.locked {
                    Button("解锁") {
                        store.performUrgent(.remoteUnlock(host.hostId), "已解锁 \(host.hostId)")
                    }
                } else {
                    Button("锁定") {
                        store.performUrgent(.remoteLock(host.hostId, "owner_locked"), "已锁定 \(host.hostId)")
                    }
                }
                Button("切断", role: .destructive) {
                    store.performUrgent(.remoteKill(host.hostId), "已切断 \(host.hostId)")
                }
                Button("移除", role: .destructive, action: onRemove)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("地址：\(host.addresses.joined(separator: ", ")):\(host.port)  ·  CIDR：\(host.allowedCidrs.joined(separator: ", "))")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                Text("指纹：\(host.hostKeySha256)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                if let reason = host.lockReason, host.locked {
                    Text("锁定原因：\(reason)")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.red)
                }
            }

            HStack(spacing: 12) {
                Text("目录：\(host.roots.keys.sorted().joined(separator: "、"))")
                Text("服务：\(host.services.isEmpty ? "无" : host.services.keys.sorted().joined(separator: "、"))")
                Text("模板：\(host.templates.isEmpty ? "无" : host.templates.keys.sorted().joined(separator: "、"))")
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            if let testReport {
                VStack(alignment: .leading, spacing: 6) {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 8)], alignment: .leading, spacing: 6) {
                        ForEach(testReport.checks) { check in
                            Tag(text: "\(check.name): \(check.detail)", color: check.ok ? .green : .red)
                        }
                    }
                    if testReport.checks.contains(where: { $0.name == "cidr_check" && !$0.ok }) {
                        Text("提示：远端地址不在允许 CIDR 内，请点击“重新配对”更新网段并在算力机重跑脚本。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if testReport.checks.contains(where: { !$0.ok && $0.detail.contains("PermissionDenied") }) {
                        Text("提示：SSH 公钥认证被远端拒绝（常见于 Windows 本地账号无独立 Profile 或脚本未同步），请点击“重新配对”生成最新脚本并在算力机以管理员重新执行。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if testReport.checks.contains(where: { !$0.ok && $0.name.hasPrefix("http_") && ($0.detail.contains("ChannelOpenError") || $0.detail.contains("service_unreachable")) }) {
                        Text("提示：SSH 隧道已连通，但远端本机服务（如 ComfyUI）未启动或端口不一致。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if testReport.checks.contains(where: { !$0.ok && $0.name == "dispatcher_ping" && $0.detail.contains("Access is denied") }) {
                        Text("提示：SSH 与远端服务已连通，但受限账号无权执行 Python 分发器（常见于 Python 装在用户目录），请点击“重新配对”生成最新脚本并在算力机重跑。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }
        }
    }
}

private struct RemotePairingWizardSheet: View {
    let store: BridgeStore
    let existing: RemoteHostSummary?
    @Environment(\.dismiss) private var dismiss

    @State private var step = 1
    @State private var hostId: String
    @State private var displayName: String
    @State private var osFamily: String
    @State private var preset: String
    @State private var cidr: String
    @State private var exchangeDir = ""
    @State private var comfyPort: String
    @State private var keepCurrentUser = true
    @State private var extraAdminUsers = ""
    @State private var detectedSubnets: [LocalSubnet] = []
    @State private var generated: RemoteInitScriptResult?
    @State private var pairingCode = ""
    @State private var errorText: String?
    @State private var working = false

    init(store: BridgeStore, existing: RemoteHostSummary? = nil) {
        self.store = store
        self.existing = existing
        let inferredPreset: String
        if let existing {
            if existing.services.keys.contains("comfyui") {
                inferredPreset = "comfyui_blender"
            } else if !existing.templates.isEmpty {
                inferredPreset = "generic_compute"
            } else {
                inferredPreset = "sftp_only"
            }
        } else {
            inferredPreset = "comfyui_blender"
        }
        let initialPort = existing?.services["comfyui"]?.port ?? 8188
        _hostId = State(initialValue: existing?.hostId ?? "win4090")
        _displayName = State(initialValue: existing?.displayName ?? "Local RTX 4090")
        _osFamily = State(initialValue: existing?.osFamily ?? "windows")
        _preset = State(initialValue: inferredPreset)
        _cidr = State(initialValue: existing?.allowedCidrs.joined(separator: ", ") ?? "")
        _comfyPort = State(initialValue: String(initialPort))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("\(existing == nil ? "远端主机三步配对向导" : "重新配对 \(existing?.hostId ?? "")") · 第 \(step) / 3 步")
                    .font(.title3.weight(.semibold))
                Spacer()
                Button("关闭") { dismiss() }
            }

            if let errorText {
                Text(errorText)
                    .font(.callout)
                    .foregroundStyle(.red)
            }

            if step == 1 {
                Form {
                    TextField("主机别名 (host_id)", text: $hostId)
                    TextField("显示名称", text: $displayName)
                    Picker("系统类型", selection: $osFamily) {
                        Text("Windows (PowerShell)").tag("windows")
                        Text("Linux (Bash)").tag("linux")
                    }
                    Picker("配置预设", selection: $preset) {
                        Text("ComfyUI + Blender").tag("comfyui_blender")
                        Text("通用算力机").tag("generic_compute")
                        Text("仅 SFTP").tag("sftp_only")
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        TextField("允许的源网段 (CIDR，多网段逗号分隔)", text: $cidr)
                        HStack(spacing: 6) {
                            if !detectedSubnets.isEmpty {
                                Button("设为当前本机网段") {
                                    cidr = RemoteCIDRHelper.defaultCIDRText(from: detectedSubnets)
                                }
                                .font(.caption)
                                .controlSize(.small)
                                ForEach(detectedSubnets.prefix(3)) { subnet in
                                    Button("+ \(subnet.cidr) (\(subnet.interface))") {
                                        var list = RemoteCIDRHelper.parse(cidr)
                                        if !list.contains(subnet.cidr) {
                                            list.append(subnet.cidr)
                                            cidr = list.joined(separator: ", ")
                                        }
                                    }
                                    .font(.caption)
                                    .controlSize(.small)
                                }
                            } else {
                                Text("未检测到活动非回环 IPv4 网段，请手动填写")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button {
                                detectedSubnets = RemoteCIDRHelper.detectLocalSubnets()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                            }
                            .help("重新扫描本机网卡网段")
                            .buttonStyle(.borderless)
                        }
                        Text("可填多个网段（如热点与局域网切换），用逗号分隔。")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Toggle("保留算力机当前管理员的终端 SSH 登录（推荐）", isOn: $keepCurrentUser)
                    TextField("额外允许 SSH 登录的用户名（可选，逗号分隔）", text: $extraAdminUsers)
                    TextField("资产根目录（留空使用默认）", text: $exchangeDir)
                    if preset == "comfyui_blender" {
                        TextField("ComfyUI 回环端口", text: $comfyPort)
                    }
                }
                .formStyle(.grouped)

                HStack {
                    Spacer()
                    Button("生成双密钥与安装脚本") {
                        generateScript()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || hostId.isEmpty || cidr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } else if step == 2, let gen = generated {
                Text(gen.osFamily == "windows"
                     ? "请将下方脚本复制到 Windows 算力机，以管理员身份在 PowerShell 中运行一次。"
                     : "请将下方脚本复制到 Linux 算力机，以 root / sudo 身份运行一次。")
                    .foregroundStyle(.secondary)
                ConsoleText(text: gen.script)
                HStack {
                    Button("复制脚本", systemImage: "doc.on.doc") {
                        store.copy(gen.script, name: gen.filename)
                    }
                    Spacer()
                    Button("上一步") { step = 1 }
                    Button("我已运行，去粘贴配对码") { step = 3 }
                        .buttonStyle(.borderedProminent)
                }
            } else if step == 3 {
                Text("粘贴远端脚本末尾输出的配对码（以 GBL-PAIR-V1: 开头）：")
                    .foregroundStyle(.secondary)
                TextEditor(text: $pairingCode)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 110)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(.separator))
                HStack {
                    Button("上一步") { step = 2 }
                    Spacer()
                    Button("完成配对并锁定指纹") {
                        completePairing()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || pairingCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .padding(22)
        .frame(width: 660, height: 560)
        .onAppear {
            let found = RemoteCIDRHelper.detectLocalSubnets()
            detectedSubnets = found
            if existing == nil && cidr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                cidr = RemoteCIDRHelper.defaultCIDRText(from: found)
            }
        }
    }

    private func generateScript() {
        let trimmedHost = hostId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty, !trimmedHost.hasPrefix("-") else {
            errorText = "主机别名不能为空且不能以 '-' 开头"
            return
        }
        let cidrs = RemoteCIDRHelper.parse(cidr)
        if let err = RemoteCIDRHelper.validate(cidrs) {
            errorText = err
            return
        }
        let extras = RemoteCIDRHelper.parse(extraAdminUsers)
        if let bad = extras.first(where: { $0.hasPrefix("-") }) {
            errorText = "额外用户名不能以 '-' 开头：\(bad)"
            return
        }
        guard let portVal = Int(comfyPort.trimmingCharacters(in: .whitespacesAndNewlines)), (1...65535).contains(portVal) else {
            errorText = "ComfyUI 端口必须是 1 到 65535 之间的整数"
            return
        }
        working = true
        errorText = nil
        let exDir = exchangeDir.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            defer { working = false }
            do {
                generated = try await store.generateRemoteInitScript(
                    hostId: trimmedHost,
                    osFamily: osFamily,
                    cidrs: cidrs,
                    preset: preset,
                    exchangeDir: exDir.isEmpty ? nil : exDir,
                    comfyPort: portVal,
                    keepCurrentUser: keepCurrentUser,
                    allowAdminUsers: extras
                )
                step = 2
            } catch {
                errorText = error.localizedDescription
            }
        }
    }

    private func completePairing() {
        let trimmedHost = hostId.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedHost.isEmpty && trimmedHost.hasPrefix("-") {
            errorText = "主机别名不能以 '-' 开头"
            return
        }
        let cidrs = RemoteCIDRHelper.parse(cidr)
        if let err = RemoteCIDRHelper.validate(cidrs) {
            errorText = err
            return
        }
        working = true
        errorText = nil
        Task {
            defer { working = false }
            do {
                let paired = try await store.pairRemoteHost(
                    code: pairingCode.trimmingCharacters(in: .whitespacesAndNewlines),
                    cidrs: cidrs,
                    displayName: displayName.trimmingCharacters(in: .whitespacesAndNewlines),
                    hostId: trimmedHost.isEmpty ? nil : trimmedHost
                )
                store.notify("已成功配对远端主机 \(paired.hostId)")
                if store.daemonUp {
                    store.runRemoteSelfTest(paired.hostId)
                }
                dismiss()
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}
