import SwiftUI

struct OverviewView: View {
    let store: BridgeStore
    @State private var copied = false
    @State private var copyToken = 0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                headerCard
                metricsGrid
                connectorCard
                setupGuideCard
            }
            .padding(24)
        }
        .navigationTitle("概览与连接")
    }

    private var headerCard: some View {
        let isReady = store.doctor?.ready ?? false
        let isEnabled = store.doctor?.enabled ?? false
        let needsProjectToEnable = !isEnabled && store.projects.isEmpty
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 14) {
                Image(systemName: isReady ? "checkmark.shield.fill" : "pause.circle.fill")
                    .font(.system(size: 38))
                    .foregroundStyle(isReady ? .green : .orange)
                VStack(alignment: .leading, spacing: 4) {
                    Text(isReady ? "Bridge 已就绪，可供 Gemini Mac 连接" : (isEnabled ? "已开启，但尚未登记任何项目" : "Bridge 连接器已暂停"))
                        .font(.title2.bold())
                    Text(store.doctor.map { "版本 v\($0.localVersion) · \($0.profile) · MCP SDK \($0.mcp)" } ?? "正在检测本机安装环境…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if store.doctor != nil {
                    VStack(alignment: .trailing, spacing: 4) {
                        Button(isEnabled ? "暂停连接器" : "开启连接器") {
                            Task { await store.toggleConnector() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(isEnabled ? .orange : (needsProjectToEnable ? .secondary : .green))
                        .disabled(store.isLoading || needsProjectToEnable)
                        .help(needsProjectToEnable ? "请先在「项目管理」添加至少一个项目后再开启连接器" : "")
                        if needsProjectToEnable {
                            Label("请先添加项目", systemImage: "info.circle")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }
                }
            }

            if store.installations.count > 1 {
                Divider()
                HStack {
                    Label("管理版本", systemImage: "shippingbox")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Picker("管理版本", selection: Binding(
                        get: { store.selectedInstallation },
                        set: { if let v = $0 { store.selectInstallation(v) } }
                    )) {
                        ForEach(store.installations) { inst in
                            Text("v\(inst.version)  (\(inst.name))").tag(Optional(inst))
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 320)
                    Spacer()
                }
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    private var metricsGrid: some View {
        let editableCount = store.projects.filter(\.editable).count
        let enabledTasks = store.projects.reduce(0) { $0 + $1.tasksEnabled }
        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 180), spacing: 14)], spacing: 14) {
            MetricTile(title: "已登记项目", value: "\(store.projects.count)", icon: "folder.fill", tint: .blue)
            MetricTile(title: "允许编辑", value: "\(editableCount)", icon: "pencil.line", tint: .green)
            MetricTile(title: "已启用命令", value: "\(enabledTasks)", icon: "terminal.fill", tint: .purple)
            MetricTile(
                title: "固定 MCP 工具",
                value: (store.doctor?.profile.hasSuffix("-personal-edit") == true)
                    ? (BridgePrefixDiscovery.compareVersions(store.doctor?.localVersion ?? "0", "0.8.0") != .orderedAscending ? "20" : "19")
                    : "—",
                icon: "wrench.and.screwdriver.fill",
                tint: .teal
            )
        }
    }

    private var connectorCard: some View {
        let cmd = store.connectorCommand ?? store.selectedInstallation?.geminiURL.path ?? "尚未检测到安装"
        return VStack(alignment: .leading, spacing: 10) {
            Text("Gemini Mac 连接器命令")
                .font(.headline)
            Text("在 Gemini Mac 设置 → 连接器（MCP）中添加本地 stdio 连接器时，把下面这一行粘贴到「命令（Command）」栏，参数（Args）留空即可。")
                .font(.callout)
                .foregroundStyle(.secondary)
            HStack(spacing: 10) {
                Text(verbatim: cmd)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                Button {
                    store.copyToClipboard(cmd)
                    copied = true
                    copyToken += 1
                    let token = copyToken
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        if copyToken == token { copied = false }
                    }
                } label: {
                    Label(copied ? "已复制" : "复制路径", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .disabled(store.connectorCommand == nil && store.selectedInstallation == nil)
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    private var setupGuideCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("新手三步上手")
                .font(.headline)
            StepRow(number: "1", title: "在「项目管理」添加你的代码文件夹", detail: "点按钮选文件夹即可，支持开启或随时切回只读。")
            StepRow(number: "2", title: "在「白名单命令」一键扫描并启用测试命令", detail: "Bridge 自动识别项目技术栈，中文解释每条命令的作用与风险，无需重启 Gemini。")
            StepRow(number: "3", title: "在「静态体检」随时查问题", detail: "零执行扫完 Python、JS/TS、YAML、JSON、TOML、HTML/CSS 与配置一致性。")
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct MetricTile: View {
    let title: String
    let value: String
    let icon: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon)
                .font(.callout)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 28, weight: .bold, design: .rounded))
                .foregroundStyle(tint)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct StepRow: View {
    let number: String
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(number)
                .font(.caption.bold())
                .foregroundStyle(.white)
                .frame(width: 22, height: 22)
                .background(Color.accentColor, in: Circle())
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
