import SwiftUI

struct MenuBarPopoverView: View {
    let store: BridgeStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack {
                StatusLight(store: store)
                Spacer()
                Tag(text: "v1.3.0", color: .secondary)
                Tag(text: "\(store.running) 个运行中", color: .blue)
            }
            Text(store.clientText).font(.callout).foregroundStyle(.secondary)
            L3KillSwitchBanner(store: store, compact: true)
            if let first = store.pendingApprovals.first {
                ApprovalCard(store: store, ticket: first, compact: true)
                if store.pendingApprovals.count > 1 {
                    Text("另有 \(store.pendingApprovals.count - 1) 项待审批，请打开主窗口查看")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            HStack {
                Button(store.paused ? "恢复" : "暂停", systemImage: store.paused ? "play" : "pause") {
                    store.perform(.pause(!store.paused), "暂停状态已更新")
                }.buttonStyle(.borderedProminent).disabled(store.current == nil || store.mutating)
                Spacer()
                Button("终止全部终端", role: .destructive) {
                    store.performUrgent(.killAll, "已终止全部终端会话")
                }.disabled(!store.daemonUp)
            }
            if store.remoteEnabled || !store.activeRemoteLeases.isEmpty || (store.remoteSummary?.activeJobs ?? 0) > 0 {
                Button("紧急切断远端", systemImage: "bolt.shield.fill", role: .destructive) {
                    store.performUrgent(.remoteKill(nil), "已切断全部远端主机连接并吊销远端租约")
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            Text("最近活动").font(.headline)
            ActivityRows(rows: Array(store.activity.prefix(3)), compact: true)
            if let banner = store.banner, banner.isError {
                Text(banner.text).foregroundStyle(.orange).lineLimit(2)
            }
            Divider()
            HStack {
                Button("打开主窗口", systemImage: "macwindow") {
                    openWindow(id: "main")
                    NSApp.activate()
                }
                Spacer()
                Button("退出管理器") { NSApp.terminate(nil) }
            }
        }
        .padding(18).frame(width: 370)
        .task { store.startMonitoring(); await store.refreshOverview() }
    }
}

struct ActivityRows: View {
    let rows: [ActivityEntry]
    var compact = false
    var body: some View {
        if rows.isEmpty {
            Text("等待客户端调用工具").foregroundStyle(.secondary)
        }
        ForEach(rows) { item in
            HStack(spacing: 9) {
                Image(systemName: item.ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                    .foregroundStyle(item.ok ? Color.green : .orange)
                    .accessibilityLabel(item.ok ? "成功" : "失败")
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.tool).font(.system(.callout, design: .monospaced))
                    Text([item.workspace, item.error, item.target].compactMap { $0 }
                        .filter { !$0.isEmpty }.joined(separator: " · "))
                        .lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary).font(.caption)
                }
                Spacer()
                if !compact {
                    Text(Date(timeIntervalSince1970: item.time), style: .time)
                        .font(.callout).foregroundStyle(.secondary)
                }
                Text("\(item.elapsedMs, specifier: "%.1f") ms")
                    .monospacedDigit().font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
