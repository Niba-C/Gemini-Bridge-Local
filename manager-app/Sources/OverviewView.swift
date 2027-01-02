import SwiftUI

struct OverviewView: View {
    let store: BridgeStore

    var body: some View {
        PanelPage(title: "本地运行状态", hint: "通过本机标准输入输出连接 MCP 客户端。项目文件和终端会话由当前用户的 Daemon 管理。") {
            Panel(title: "Gemini Bridge Local 1.3.0", symbol: "desktopcomputer") {
                HStack(spacing: 12) {
                    StatusLight(store: store)
                    if let channel = store.report?.daemon?.transportAvailable, channel != "none" {
                        Tag(text: channel == "uds" ? "Unix 套接字" : "文件队列", color: .teal)
                    }
                    Spacer()
                    Button(store.paused ? "恢复" : "暂停", systemImage: store.paused ? "play.fill" : "pause.fill") {
                        store.perform(.pause(!store.paused), store.paused ? "已恢复" : "已暂停新写入和命令")
                    }
                    .buttonStyle(.borderedProminent)
                    Button("终止全部会话", role: .destructive) {
                        store.perform(.killAll, "全部终端会话已终止")
                    }.disabled(!store.daemonUp || store.running == 0)
                }
                HStack {
                    Tag(text: store.daemonUp ? "本地服务在线" : "本地服务离线", color: store.daemonUp ? .green : .orange)
                    if let sb = store.report?.sandbox {
                        Tag(text: sb.seatbeltOk ? "Seatbelt 就绪" : "Seatbelt 异常", color: sb.seatbeltOk ? .teal : .orange)
                        Tag(text: sb.logStreamOk ? "Log 监控在线" : "Log 监控离线", color: sb.logStreamOk ? .teal : .secondary)
                        Tag(text: sb.proxyOk ? "出口代理在线" : "出口代理离线", color: sb.proxyOk ? .teal : .secondary)
                    }
                    Text(store.clientText).foregroundStyle(.secondary).monospacedDigit()
                }
                L3KillSwitchBanner(store: store)
                if store.report?.ready != true || store.report?.clientActivity?.lastSeenAt == nil {
                    ViewThatFits {
                        HStack(spacing: 10) { checklist }
                        VStack(alignment: .leading, spacing: 6) { checklist }
                    }.font(.callout)
                }
                Divider()
                HStack(spacing: 16) {
                    Metric(value: store.report?.workspaceTotal ?? 0, title: "已登记工作区")
                    Divider()
                    Metric(value: 14 + (store.dccEnabled ? 6 : 0) + (store.remoteEnabled ? 6 : 0), title: "当前工具")
                    Divider()
                    Metric(value: store.running, title: "运行中")
                    Divider()
                    Metric(value: store.pendingApprovals.count, title: "待审批")
                    Divider()
                    Metric(value: store.leases.count, title: "活跃租约")
                    Divider()
                    Metric(value: store.report?.snapshotQuota?.records ?? 0, title: "快照记录")
                }.frame(height: 58)
                Text("暂停会拦截新的写入、命令和终端输入。已启动的服务继续运行，可单独终止。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Panel(title: "最近操作", symbol: "waveform.path.ecg") {
                ActivityRows(rows: Array(store.activity.prefix(8)))
            }
            Panel(title: "本机服务", symbol: "power") {
                HStack {
                    Text("Aqua Daemon")
                    Tag(text: store.daemonUp ? "在线" : "离线", color: store.daemonUp ? .green : .secondary)
                    if let pid = store.report?.daemon?.pid {
                        Text("PID \(String(pid))").foregroundStyle(.secondary).monospacedDigit()
                    }
                    Spacer()
                    Button(store.daemonUp ? "停止 Daemon" : "启动 Daemon") {
                        store.perform(.daemon(store.daemonUp ? "stop" : "start"), store.daemonUp ? "服务已停止" : "服务已启动")
                    }
                }
                HStack {
                    Text("MCP 连接器")
                    Tag(text: store.report?.enabled == true ? "已启用" : "已停用")
                    Spacer()
                    Button(store.report?.enabled == true ? "停用连接器" : "启用连接器") {
                        store.perform(.enable(store.report?.enabled != true), "连接器设置已更新")
                    }
                }
            }
            Panel(title: "连接客户端", symbol: "link") {
                if let config = store.config {
                    Text(config.gemini).font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                    HStack {
                        Button("复制 Gemini Mac 命令", systemImage: "doc.on.doc") {
                            store.copy(config.gemini, name: "Gemini Mac 命令路径")
                        }
                        Button("复制 Claude Desktop JSON", systemImage: "curlybraces") {
                            store.copy(config.claudeJSON, name: "Claude Desktop 配置")
                        }
                    }
                } else {
                    Text("等待读取本地配置").foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder private var checklist: some View {
        step("运行环境", store.current != nil)
        step("后台在线", store.daemonUp)
        step("登记目录", !store.workspaces.isEmpty)
        step("复制配置", store.configCopied || store.report?.clientActivity?.lastSeenAt != nil)
        step("客户端通信", store.report?.clientActivity?.lastSeenAt != nil)
    }

    private func step(_ title: String, _ done: Bool) -> some View {
        Label(title, systemImage: done ? "checkmark.circle.fill" : "circle")
            .foregroundStyle(done ? Color.green : .secondary)
    }
}

private struct Metric: View {
    let value: Int
    let title: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(String(value)).font(.title.weight(.medium)).monospacedDigit()
            Text(title).font(.callout).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}
