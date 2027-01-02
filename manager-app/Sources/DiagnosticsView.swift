import SwiftUI

struct DiagnosticsView: View {
    let store: BridgeStore
    @State private var version = ""
    @State private var source = "daemon"
    private var chosen: BridgeInstallation? {
        store.installations.first(where: { $0.id == version }) ?? store.installations.first
    }

    var body: some View {
        PanelPage(title: "诊断与日志", hint: "查看当前服务的自检结果和本机工具链。旧版本仅显示安装信息。") {
            Panel(title: "并存安装", symbol: "externaldrive") {
                if let selected = chosen {
                    Picker("查看版本", selection: Binding(get: { selected.id }, set: { version = $0 })) {
                        ForEach(store.installations) { item in
                            Text("v\(item.version)" + (item.isCurrent ? " · 当前管理" : " · 只读")).tag(item.id)
                        }
                    }.fixedSize()
                    Text(selected.prefixURL.path).textSelection(.enabled).foregroundStyle(.secondary)
                    if !selected.isCurrent {
                        Text("查看旧版不会执行它的命令，也不会更改客户端连接。")
                        Button("复制旧版 Gemini 路径") { store.copy(selected.geminiURL.path, name: "旧版命令路径") }
                    }
                } else {
                    Text("没有找到受信任的本地安装").foregroundStyle(.secondary)
                }
            }
            if chosen?.isCurrent == true {
                HStack {
                    Text("摘要包含版本、服务状态、工具链和最近 10 条错误码。")
                        .font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button("复制诊断摘要", systemImage: "doc.on.doc") {
                        store.copy(store.diagnosticSummary, name: "诊断摘要")
                    }
                }
                ProxyPanel(store: store)
                Panel(title: "本机工具链", symbol: "hammer") {
                    Grid(alignment: .leading, horizontalSpacing: 22, verticalSpacing: 7) {
                        ForEach(store.tools.keys.sorted(), id: \.self) { key in
                            GridRow {
                                Text(key).fontWeight(.medium)
                                Text((store.tools[key] ?? nil) ?? "未发现")
                                    .foregroundStyle(.secondary).textSelection(.enabled).lineLimit(2)
                            }
                        }
                    }.font(.system(.callout, design: .monospaced))
                }
                Panel(title: "环境自检", symbol: "checkmark.seal") {
                    ConsoleText(text: store.rawReport)
                }
                Panel(title: "近期日志", symbol: "text.alignleft") {
                    Picker("来源", selection: $source) {
                        Text("daemon.log").tag("daemon")
                        Text("stdio.log").tag("stdio")
                    }.pickerStyle(.segmented).fixedSize()
                    ConsoleText(text: store.logText)
                }
            }
        }
        .task(id: source + (chosen?.id ?? "")) {
            if chosen?.isCurrent == true { await store.diagnostics(source) }
        }
    }
}

private struct ProxyPanel: View {
    let store: BridgeStore
    @State private var name = "HTTPS_PROXY"
    @State private var value = ""
    var body: some View {
        Panel(title: "网络代理环境", symbol: "network") {
            if let network = store.network, !network.keys.isEmpty {
                ForEach(network.keys, id: \.self) { key in
                    HStack {
                        Text(key).font(.system(.callout, design: .monospaced))
                        Text(network.values[key] ?? "").foregroundStyle(.secondary).lineLimit(1)
                        Spacer()
                        Button("移除") { store.perform(.networkSet([key:""]), "代理项已移除") }
                    }
                }
            } else { Text("未配置代理").foregroundStyle(.secondary) }
            HStack {
                Picker("代理键", selection: $name) {
                    ForEach(["HTTPS_PROXY","HTTP_PROXY","ALL_PROXY","NO_PROXY"], id: \.self) { Text($0).tag($0) }
                }.labelsHidden().fixedSize().onChange(of: name) { _, _ in value = "" }
                SecureField("地址或例外列表", text: $value)
                Button("设置") {
                    store.perform(.networkSet([name:value]), "代理已保存")
                    value = ""
                }.disabled(value.isEmpty || value.utf8.count > 2048)
                Button("清空全部", role: .destructive) { store.perform(.networkClear, "代理已清空") }
            }
            Text("仅对新命令生效。L0–L2 沙箱下由本机出口代理串联上游，凭据不会传给子进程；仅 L3 破窗直接继承。")
                .font(.callout).foregroundStyle(.secondary)
        }
    }
}
