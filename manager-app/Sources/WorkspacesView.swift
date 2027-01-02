import SwiftUI
import UniformTypeIdentifiers

struct WorkspacesView: View {
    let store: BridgeStore
    @State private var picking = false
    private struct Folder: Identifiable { let url: URL; var id: URL { url } }
    @State private var newFolder: Folder?
    @State private var filter = ""
    @State private var pendingImport: BridgeInstallation?
    private var filtered: [WorkspaceEntry] {
        store.workspaces.filter { filter.isEmpty || [$0.name, $0.title, $0.root].joined(separator: " ").localizedCaseInsensitiveContains(filter) }
    }
    @State private var toRemove: WorkspaceEntry?

    var body: some View {
        PanelPage(title: "工作区", hint: "登记项目目录或它的父目录。绝对路径优先匹配登记范围最小的工作区。") {
            HStack {
                Button("添加目录", systemImage: "folder.badge.plus") { picking = true }
                    .buttonStyle(.borderedProminent)
                let old = store.installations.filter { ["1.2.0", "1.1.0", "1.0.0", "0.9.0"].contains($0.version) }
                if !old.isEmpty {
                    Menu("导入旧版工作区") {
                        ForEach(old) { source in Button("v" + source.version) { pendingImport = source } }
                    }.fixedSize()
                }
                TextField("搜索名称或路径", text: $filter).textFieldStyle(.roundedBorder)
                Text("共 \(store.workspaces.count) 个").foregroundStyle(.secondary)
            }
            Text("可拖入文件夹登记。开启执行权限的目录默认运行在 L1 Seatbelt 沙箱中，越界或外网需经本机审批。")
                .font(.callout).foregroundStyle(.secondary)
            if store.workspaces.isEmpty {
                ContentUnavailableView("尚未登记目录", systemImage: "folder",
                                       description: Text("添加工作区后，连接器才能访问其中的文件。"))
            }
            ForEach(filtered) { entry in
                WorkspacePanel(store: store, entry: entry) { toRemove = entry }
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { result in
            do { newFolder = Folder(url: try result.get()) }
            catch { store.notify(error.localizedDescription, error: true) }
        }
        .onDrop(of: [.fileURL], isTargeted: nil) { providers in
            guard let provider = providers.first else { return false }
            provider.loadDataRepresentation(forTypeIdentifier: UTType.fileURL.identifier) { data, _ in
                guard let data, let url = URL(dataRepresentation: data, relativeTo: nil),
                      url.isFileURL, (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true else { return }
                Task { @MainActor in newFolder = Folder(url: url) }
            }
            return true
        }
        .sheet(item: $newFolder) { folder in AddFolder(store: store, path: folder.url.path) }
        .confirmationDialog("导入旧版工作区", isPresented: Binding(get: { pendingImport != nil },
                            set: { if !$0 { pendingImport = nil } }), presenting: pendingImport) { source in
            Button("保留原权限并导入") {
                let path = source.prefixURL.path
                let cmd: OwnerCommand = source.version == "1.2.0" ? .importV120(path)
                    : source.version == "1.1.0" ? .importV110(path)
                    : source.version == "1.0.0" ? .importV100(path)
                    : .importLegacy(path, false)
                store.perform(cmd, "已导入登记")
            }
        } message: { source in
            Text("从 v\(source.version) 导入登记与默认项。旧版可执行的项目仍可执行（默认运行在 L1 沙箱中），v0.9.0 的可编辑项目会获得执行权限。")
        }
        .confirmationDialog("移除工作区", isPresented: Binding(get: { toRemove != nil },
                            set: { if !$0 { toRemove = nil } }), presenting: toRemove) { item in
            Button("移除登记", role: .destructive) { store.perform(.remove(item.name), "已移除登记") }
            Button("取消", role: .cancel) {}
        } message: { item in
            Text("移除 \(item.name) 后，磁盘文件保持不变，旧快照将无法通过这条登记回滚。")
        }
    }
}

private struct WorkspacePanel: View {
    let store: BridgeStore
    let entry: WorkspaceEntry
    let remove: () -> Void
    @State private var editing = false
    @State private var label = ""
    @State private var rebind = false

    var body: some View {
        Panel(title: entry.title, symbol: "folder") {
            HStack {
                Text(entry.name + " · " + entry.root).textSelection(.enabled)
                    .foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                Spacer()
                Button("改名") { label = entry.title; editing = true }
                Button("在 Finder 中显示") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: entry.root)])
                }
            }
            HStack {
                if entry.isDefault == true { Tag(text: "默认", color: .blue) }
                if let expires = entry.expiresAt {
                    TimelineView(.periodic(from: .now, by: 1)) { tick in
                        let left = max(0, Int(expires - tick.date.timeIntervalSince1970))
                        Tag(text: "\(left / 60) 分 \(left % 60) 秒后恢复\(entry.revertAccess?.title ?? "只读")", color: .orange)
                    }
                }
                if entry.available == false {
                    Tag(text: "路径或身份已改变", color: .orange)
                    Button("重新核验") { store.perform(.rebind(entry.name, nil), "已核验，请确认旧快照身份") }
                    Button("重绑目录") { rebind = true }
                }
                ForEach(entry.engine?.names ?? [], id: \.self) { engine in Tag(text: engine, color: .teal) }
                Spacer()
            }
            HStack {
                Picker("权限", selection: Binding(get: { entry.access }, set: { value in
                    store.perform(.access(entry.name, value), "已更新 \(entry.name) 的权限")
                })) {
                    ForEach(WorkspaceAccess.allCases) { access in Text(access.title).tag(access) }
                }.pickerStyle(.segmented).fixedSize()
                Menu("临时授权") {
                    if entry.access == .readOnly {
                        Button("临时读写 1 小时") {
                            store.perform(.temporary(entry.name, .readWrite, 60, .readOnly), "已授权读写一小时")
                        }
                    }
                    if entry.access != .workspace {
                        Button("临时执行 30 分钟") {
                            store.perform(.temporary(entry.name, .workspace, 30, entry.revertAccess ?? entry.access), "已授权执行 30 分钟")
                        }
                    }
                    if let revert = entry.revertAccess {
                        Button("立即恢复" + revert.title) { store.perform(.access(entry.name, revert), "已结束临时授权") }
                    }
                }.fixedSize().disabled(entry.access == .workspace && entry.expiresAt == nil)
                Spacer()
                if entry.isDefault != true {
                    Button("设为默认") { store.perform(.setDefault(entry.name), "已设为默认工作区") }
                }
                Button("移除", role: .destructive, action: remove)
            }
            Divider()
            if entry.access == .workspace {
                let presets = Set(entry.sandboxPresets ?? [])
                let wsLeases = store.leases.filter { $0.workspace == entry.name }
                let hasL3 = wsLeases.contains { $0.level == "L3" }
                let badgeText = hasL3 ? "L3 免沙箱生效" : (!presets.isEmpty || !wsLeases.isEmpty ? "L2 沙箱开小口" : "L1 标准沙箱")
                let badgeColor: Color = hasL3 ? .red : (!presets.isEmpty || !wsLeases.isEmpty ? .orange : .teal)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 10) {
                        Tag(text: badgeText, color: badgeColor)
                        Toggle("允许 Localhost 环回", isOn: Binding(
                            get: { entry.allowLocalhost ?? true },
                            set: { value in
                                store.perform(.workspaceSandbox(entry.name, nil, value), "已更新 Localhost 环回策略")
                            }
                        ))
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        Menu("L2 能力预设（\(presets.count)）") {
                            ForEach(["pkg_js", "pkg_python", "pkg_rust_go", "xcode_swift", "metal_gpu", "chromium", "unreal"], id: \.self) { preset in
                                Button {
                                    var next = presets
                                    if next.contains(preset) { next.remove(preset) } else { next.insert(preset) }
                                    store.perform(.workspaceSandbox(entry.name, Array(next).sorted(), nil), "已更新 L2 能力预设")
                                } label: {
                                    if presets.contains(preset) {
                                        Label(preset, systemImage: "checkmark")
                                    } else {
                                        Text(preset)
                                    }
                                }
                            }
                            if !presets.isEmpty {
                                Divider()
                                Button("清空全部预设", role: .destructive) {
                                    store.perform(.workspaceSandbox(entry.name, [], nil), "已清空 L2 能力预设")
                                }
                            }
                        }
                        .fixedSize()
                        Spacer()
                    }
                    Text("开启 Localhost 环回后允许访问本机 127.0.0.1 开发服务（含本机代理端口）。")
                        .font(.caption2).foregroundStyle(.secondary)
                    if !wsLeases.isEmpty {
                        FlowLayoutLeases(store: store, leases: wsLeases)
                    }
                }
            } else {
                HStack(spacing: 10) {
                    Toggle("允许 L0 只读沙箱执行", isOn: Binding(
                        get: { entry.allowRoExec ?? false },
                        set: { value in
                            store.perform(.workspaceRoExec(entry.name, value), value ? "已开启 L0 只读沙箱执行" : "已关闭 L0 只读沙箱执行")
                        }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    Text("开启后仅允许断网只读执行，禁止写入与提权。")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                }
            }
        }
        .alert("编辑显示名称", isPresented: $editing) {
            TextField("显示名称", text: $label)
            Button("取消", role: .cancel) {}
            Button("保存") { store.perform(.label(entry.name, label), "已更新显示名称") }
                .disabled(label.isEmpty || label.count > 128)
        }
        .fileImporter(isPresented: $rebind, allowedContentTypes: [.folder]) { result in
            if let url = try? result.get() {
                store.perform(.rebind(entry.name, url.path), "已重绑目录，请核对旧快照的目录身份")
            }
        }
    }
}

private struct AddFolder: View {
    let store: BridgeStore
    let path: String
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var access: WorkspaceAccess = .readOnly
    @State private var useDefault = false
    private var valid: Bool {
        name.isEmpty || name.range(of: "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", options: .regularExpression) != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("登记工作区").font(.title2.bold())
            Text(path).foregroundStyle(.secondary).textSelection(.enabled)
            TextField("名称，留空自动生成", text: $name)
            if !valid { Text("请用字母或数字开头，只能包含英文、数字、点、下划线和短横线。").foregroundStyle(.orange) }
            Picker("权限", selection: $access) {
                ForEach(WorkspaceAccess.allCases) { item in Text(item.title).tag(item) }
            }.pickerStyle(.segmented)
            Toggle("设为默认工作区", isOn: $useDefault)
            HStack {
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("登记") {
                    store.perform(.add(path, name.isEmpty ? nil : name, access, useDefault), "工作区已登记")
                    dismiss()
                }.keyboardShortcut(.defaultAction).disabled(!valid)
            }
        }
        .padding(24).frame(width: 490)
    }
}

private struct FlowLayoutLeases: View {
    let store: BridgeStore
    let leases: [SandboxLease]
    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(leases) { lease in
                    HStack(spacing: 4) {
                        Tag(text: "\(lease.level) \(lease.scopeTitle)：\(lease.target)", color: lease.level == "L3" ? .red : .orange)
                        TimelineView(.periodic(from: .now, by: 1)) { tick in
                            let left = max(0, Int(lease.expiresAt - tick.date.timeIntervalSince1970))
                            Text("\(left / 60)m\(left % 60)s")
                                .font(.caption2).foregroundStyle(.secondary).monospacedDigit()
                        }
                        Button("撤销", systemImage: "xmark.circle.fill") {
                            store.perform(.sandboxRevoke(lease.leaseId), "已撤销租约")
                        }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 6).padding(.vertical, 3)
                    .background(.quaternary.opacity(0.35), in: Capsule())
                }
            }
        }
    }
}
