import SwiftUI

struct ApprovalBannerList: View {
    let store: BridgeStore

    var body: some View {
        let items = store.pendingApprovals
        if !items.isEmpty {
            VStack(spacing: 10) {
                ForEach(items) { ticket in
                    ApprovalCard(store: store, ticket: ticket, compact: false)
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 12)
        }
    }
}

struct ApprovalCard: View {
    let store: BridgeStore
    let ticket: ApprovalTicket
    var compact: Bool = false
    @State private var expanded = false

    private var isL3: Bool { ticket.riskLevel == "L3" || ticket.scopeType == "unsandboxed" }
    private var isRemote: Bool { ticket.scopeType == "remote" || ticket.riskLevel == "REMOTE" }
    private var accent: Color { isL3 ? .red : (isRemote ? .indigo : .orange) }
    private var fullCommand: String { ticket.commandFull ?? ticket.commandPreview }
    private var isLongOrTruncated: Bool {
        ticket.commandTruncated == true || (ticket.commandFullLength ?? fullCommand.count) > 120 || fullCommand.contains("\n")
    }
    private var ticketBusy: Bool { store.busyTicketIDs.contains(ticket.ticketId) }

    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 8 : 10) {
            HStack(spacing: 8) {
                Image(systemName: isL3 ? "exclamationmark.shield.fill" : (isRemote ? "server.rack" : "shield.lefthalf.filled"))
                    .foregroundStyle(accent)
                Text(isL3 ? "高危 L3 免沙箱破窗申请" : (isRemote ? "远端 SSH 操作审批" : "L2 沙箱定向提权申请"))
                    .font(compact ? .subheadline.weight(.semibold) : .headline)
                    .foregroundStyle(accent)
                Tag(text: ticket.workspace, color: .blue)
                if let ttl = ticket.requestedTtlMinutes {
                    Tag(text: "申请 \(ttl) 分钟", color: accent)
                }
                Spacer()
                TimelineView(.periodic(from: .now, by: 1)) { tick in
                    let left = max(0, Int(ticket.expiresAt - tick.date.timeIntervalSince1970))
                    Text("\(left) 秒后过期")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }

            if isL3 {
                Text("警告：批准后该命令将脱离 macOS Seatbelt 沙箱，以当前宿主用户完整权限执行。")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.red)
            } else if isRemote {
                Text("注意：授予远端租约将放行该目标上的同类远端操作（仍受远端策略、速率限制与指纹锁定约束）。")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.indigo)
            }

            HStack(spacing: 6) {
                Tag(text: ticket.scopeTitle, color: accent)
                Text(ticket.target)
                    .font(.system(.callout, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            Text("工作目录：\(ticket.cwd)")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            if let env = ticket.envOverrides, !env.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("自定义环境变量覆盖（\(env.count) 项）：")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    ForEach(env.keys.sorted(), id: \.self) { key in
                        Text("\(key)=\(env[key] ?? "")")
                            .font(.system(.caption2, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }
                }
                .padding(6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            VStack(alignment: .leading, spacing: 4) {
                if expanded {
                    ScrollView {
                        Text(verbatim: fullCommand)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: compact ? 140 : 220)
                } else {
                    Text(verbatim: fullCommand)
                        .font(.system(.caption, design: .monospaced))
                        .lineLimit(compact ? 2 : (isL3 ? 6 : 3))
                        .truncationMode(.tail)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                if isLongOrTruncated || ticket.commandTruncated == true {
                    HStack {
                        if let totalLen = ticket.commandFullLength {
                            Text("共 \(totalLen) 字符\(ticket.commandTruncated == true ? "（已截断展示）" : "")")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(expanded ? "收起" : "展开完整命令") {
                            expanded.toggle()
                        }
                        .font(.caption2)
                        .buttonStyle(.link)
                    }
                }
            }
            .padding(6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 6))

            if !compact {
                Text("客户端提供的原因（不可信）：\(ticket.reason)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
                    .textSelection(.enabled)
            }

            HStack(spacing: 8) {
                if isL3 {
                    Button("仅本次破窗", role: .destructive) {
                        store.performUrgent(.approveTicket(ticket.ticketId, "once", nil), "已批准本次 L3 破窗", ticketId: ticket.ticketId)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    Button("临时破窗 10 分钟") {
                        store.performUrgent(.approveTicket(ticket.ticketId, "lease", 10), "已授予 10 分钟 L3 破窗租约", ticketId: ticket.ticketId)
                    }
                } else if isRemote {
                    Button("仅本次允许") {
                        store.performUrgent(.approveTicket(ticket.ticketId, "once", nil), "已批准本次远端操作", ticketId: ticket.ticketId)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.indigo)
                    Button("授予 30 分钟") {
                        store.performUrgent(.approveTicket(ticket.ticketId, "lease", 30), "已授予 30 分钟远端租约", ticketId: ticket.ticketId)
                    }
                    if !compact {
                        Button("授予 60 分钟") {
                            store.performUrgent(.approveTicket(ticket.ticketId, "lease", 60), "已授予 60 分钟远端租约", ticketId: ticket.ticketId)
                        }
                    }
                } else {
                    Button("仅本次允许") {
                        store.performUrgent(.approveTicket(ticket.ticketId, "once", nil), "已批准本次 L2 提权", ticketId: ticket.ticketId)
                    }
                    .buttonStyle(.borderedProminent)
                    Button("授予 30 分钟") {
                        store.performUrgent(.approveTicket(ticket.ticketId, "lease", 30), "已授予 30 分钟 L2 租约", ticketId: ticket.ticketId)
                    }
                    if !compact {
                        Button("授予 60 分钟") {
                            store.performUrgent(.approveTicket(ticket.ticketId, "lease", 60), "已授予 60 分钟 L2 租约", ticketId: ticket.ticketId)
                        }
                    }
                }
                Spacer()
                Button("拒绝", role: .destructive) {
                    store.performUrgent(.denyTicket(ticket.ticketId, true), "已拒绝并锁定本会话同类提权", ticketId: ticket.ticketId)
                }
            }
            .disabled(ticketBusy)
        }
        .padding(compact ? 10 : 14)
        .background(accent.opacity(isL3 ? 0.08 : 0.05), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(accent.opacity(isL3 ? 0.85 : 0.55), lineWidth: isL3 ? 1.4 : 0.9))
    }
}

struct L3KillSwitchBanner: View {
    let store: BridgeStore
    var compact: Bool = false

    var body: some View {
        let l3 = store.activeL3Leases
        if !l3.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Image(systemName: "flame.fill").foregroundStyle(.red)
                    Text("L3 免沙箱破窗生效中（\(l3.count) 项）")
                        .font(compact ? .callout.weight(.semibold) : .headline)
                        .foregroundStyle(.red)
                    Spacer()
                    if let maxExp = l3.map(\.expiresAt).max() {
                        TimelineView(.periodic(from: .now, by: 1)) { tick in
                            let left = max(0, Int(maxExp - tick.date.timeIntervalSince1970))
                            Text("\(left / 60):\(String(format: "%02d", left % 60))")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.red)
                                .monospacedDigit()
                        }
                    }
                    Button("一键熔断 L3 破窗", role: .destructive) {
                        store.performUrgent(.sandboxRevokeAll("L3"), "已熔断全部 L3 免沙箱租约")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                }
            }
            .padding(compact ? 10 : 12)
            .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.red.opacity(0.75), lineWidth: 1.2))
        }
    }
}
