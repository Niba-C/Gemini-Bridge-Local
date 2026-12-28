import SwiftUI

struct SnapshotsView: View {
    let store: BridgeStore
    @State private var filter = ""
    private var results: [SnapshotSummary] {
        (store.snapshotList?.snapshots ?? []).filter {
            filter.isEmpty || $0.scopeText.localizedCaseInsensitiveContains(filter)
                || $0.paths.contains(where: { $0.localizedCaseInsensitiveContains(filter) })
        }
    }

    var body: some View {
        PanelPage(title: "快照与回滚", hint: "逐文件保存内容，单文件上限 20 MiB。每次回滚也会保留反向快照。") {
            if let quota = store.snapshotList?.quota {
                Panel(title: "保留配额", symbol: "internaldrive") {
                    HStack(spacing: 28) {
                        ProgressView(value: Double(quota.records), total: Double(quota.maxRecords)) {
                            Text("\(quota.records) / \(quota.maxRecords) 条记录")
                        }
                        ProgressView(value: Double(quota.usedBytes), total: Double(quota.maxBlobBytes)) {
                            Text("\(quota.used) / \(quota.maxBlobBytes / 1048576) MiB")
                        }
                    }
                    Button("立即清理", systemImage: "trash") {
                        store.perform(.gc, "已按保留规则回收快照与私有废纸篓")
                    }
                    if let bytes = quota.trashBytes, bytes > 0 {
                        Text("其中桥接私有废纸篓占用 \(Int64(bytes), format: .byteCount(style: .binary))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            TextField("按工作区或文件路径筛选", text: $filter)
                .textFieldStyle(.roundedBorder)
            if results.isEmpty {
                ContentUnavailableView("没有匹配的快照", systemImage: "clock.arrow.circlepath",
                                       description: Text("文件工具完成修改后会在这里显示记录。"))
            }
            LazyVStack(spacing: 12) {
                let rows = results
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    if index == 0 || rows[index - 1].createdAt - row.createdAt > 300 ||
                        rows[index - 1].clientSessionId != row.clientSessionId {
                        HStack {
                            Text(row.timestamp)
                            Text(row.clientSessionId.map { "MCP · " + $0.prefix(6) } ?? "本地操作")
                            Spacer()
                        }.font(.caption).foregroundStyle(.secondary)
                    }
                    SnapshotRow(store: store, row: row)
                }
            }
        }
        .alert("磁盘内容已改变", isPresented: Binding(get: { store.conflict != nil }, set: {
            if !$0 { store.conflict = nil }
        }), presenting: store.conflict) { conflict in
            Button("取消", role: .cancel) {}
            Button("强制回滚", role: .destructive) {
                store.perform(conflict.command, "已强制回滚并保存反向记录")
            }
        } message: { conflict in
            Text("以下路径与快照不一致。强制回滚会覆盖当前内容，超过单文件上限的内容无法备份。\n" +
                 conflict.paths.prefix(6).joined(separator: "\n"))
        }
    }
}

private struct SnapshotRow: View {
    let store: BridgeStore
    let row: SnapshotSummary
    @State private var expanded = false
    @State private var confirmAll = false
    @State private var preview: RollbackPreview?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(row.scopeText).font(.headline).lineLimit(2).help(row.scopeText)
                Tag(text: row.tool, color: .blue)
                Text(row.timestamp).font(.callout).foregroundStyle(.secondary)
                Spacer()
                Text(row.bytes).monospacedDigit().foregroundStyle(.secondary)
                Button("回滚", systemImage: "arrow.uturn.backward") {
                    if row.scope.count > 1 { confirmAll = true }
                    else { store.perform(.rollback(row.id, false), "已回滚并保存反向快照") }
                }
                .confirmationDialog("跨工作区回滚", isPresented: $confirmAll, titleVisibility: .visible) {
                    Button("回滚全部 \(row.scope.count) 个工作区", role: .destructive) {
                        store.perform(.rollback(row.id, false), "已回滚全部涉及的工作区")
                    }
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("这条快照会同时修改 \(row.scopeText)。请确认全部工作区都可以撤销。")
                }
                .disabled(!row.undoable || store.paused)
            }
            Button("回滚至此（含此快照）") {
                Task { preview = await store.preview(row.id) }
            }.disabled(store.paused || !row.undoable || row.scope.count > 1)
            .confirmationDialog("回滚整个区间", isPresented: Binding(get: { preview != nil },
                set: { if !$0 { preview = nil } }), presenting: preview) { range in
                if range.blocking.isEmpty, let latest = range.rolledBackSnapshots.first {
                    Button("撤销这 \(range.snapshotCount) 条改动", role: .destructive) {
                        store.perform(.range(row.id, latest, false), "区间已回滚，已生成一条反向快照")
                    }
                }
                Button("取消", role: .cancel) {}
            } message: { range in
                Text("工作区 \(row.workspace) 将撤销从此记录到最新的 \(range.snapshotCount) 条快照。这段时间执行过 \(range.commandsInWindow) 条命令，其副作用需要用 Git 检查。" +
                    (range.blocking.isEmpty ? "" : "其中 \(range.blocking.count) 条缺少备份，不能回滚。"))
            }
            Text(row.paths.prefix(4).joined(separator: "\n")).font(.system(.callout, design: .monospaced))
                .textSelection(.enabled).lineLimit(4)
            if row.snapshotWarning != nil {
                Label(row.undoable ? "部分大文件仅记录元数据" : "仅有元数据，无法完整回滚",
                      systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            DisclosureGroup("查看 \(row.paths.count) 项改动", isExpanded: $expanded) {
                if let detail = store.details[row.id] {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(detail.entries) { entry in
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(entry.title)   \(entry.displayPath)").fontWeight(.medium)
                                if let original = entry.movedFrom { Text("原路径 \(original)") }
                                if entry.trashFallback == "bridge_trash", let path = entry.trashedPath {
                                    Text("删除时移至桥接私有废纸篓 \(path)")
                                }
                                FileChanges(store: store, row: row, entry: entry)
                                Text("\(entry.beforeSize) B → \(entry.afterSize) B")
                                    .foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                    }
                    .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text("正在读取改动…").foregroundStyle(.secondary)
                }
            }
            .onChange(of: expanded) { _, value in
                if value { Task { await store.showSnapshot(row.id) } }
            }
        }
        .padding(16).background(.background, in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct FileChanges: View {
    let store: BridgeStore
    let row: SnapshotSummary
    let entry: SnapshotDetail.Entry
    @State private var file: SnapshotDiff.File?
    @State private var confirm = false

    var body: some View {
        HStack {
            Button(file == nil ? "查看差异" : "收起差异") {
                if file != nil { file = nil }
                else { Task { file = await store.diff(row.id, path: entry.path) } }
            }
            if entry.directory != true {
                Button("仅回滚此文件") { confirm = true }
                    .disabled(!row.undoable || store.paused)
                    .confirmationDialog("单文件回滚", isPresented: $confirm) {
                        Button("回滚 \(entry.displayPath)", role: .destructive) {
                            store.perform(.single(row.id, entry.path, false), "已回滚选中文件")
                        }
                    }
            }
        }
        if let file {
            if let text = file.diff, !text.isEmpty {
                ScrollView([.vertical,.horizontal]) {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(text.components(separatedBy: "\n").enumerated()), id: \.offset) { _, line in
                            Text(verbatim: line).foregroundStyle(line.hasPrefix("+") ? Color.green :
                                line.hasPrefix("-") ? Color.red : .primary)
                        }
                    }.font(.system(.caption, design: .monospaced)).padding(10)
                }.frame(height: 165).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
            } else {
                Text(file.kind == "binary" ? "二进制文件" : file.kind == "text" ? "文本内容未变" : "仅有元数据")
                    .foregroundStyle(.secondary)
            }
            if file.truncated { Text("差异预览已截断").foregroundStyle(.orange) }
        }
    }
}
