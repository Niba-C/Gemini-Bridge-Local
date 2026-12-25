import SwiftUI
import UniformTypeIdentifiers

struct ProjectsView: View {
    let store: BridgeStore
    @State private var showAddSheet = false
    @State private var projectToRemove: ProjectInfo?
    @State private var projectToToggleMode: ProjectInfo?

    var body: some View {
        Group {
            if store.projects.isEmpty {
                ContentUnavailableView {
                    Label("还没有登记任何项目", systemImage: "folder.badge.plus")
                } description: {
                    Text("点击右上角「添加项目」，选择电脑上的本地代码文件夹即可接入 Gemini Bridge。")
                } actions: {
                    Button("添加项目") { showAddSheet = true }
                        .buttonStyle(.borderedProminent)
                }
            } else {
                List {
                    ForEach(store.projects) { project in
                        ProjectRowView(
                            project: project,
                            onSetDefault: { Task { await store.setDefaultProject(name: project.name) } },
                            onRequestToggleMode: { projectToToggleMode = project },
                            onReveal: { store.revealInFinder(path: project.path) },
                            onRequestRemove: { projectToRemove = project },
                            isBusy: store.isLoading
                        )
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .navigationTitle("项目管理")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showAddSheet = true
                } label: {
                    Label("添加项目", systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showAddSheet) {
            AddProjectSheet(store: store, isPresented: $showAddSheet)
        }
        .alert(
            "移除项目登记？",
            isPresented: Binding(
                get: { projectToRemove != nil },
                set: { if !$0 { projectToRemove = nil } }
            ),
            presenting: projectToRemove
        ) { project in
            Button("取消", role: .cancel) {}
            Button("仅移除登记", role: .destructive) {
                Task { await store.removeProject(name: project.name) }
            }
        } message: { project in
            Text("将把「\(project.name)」从 Bridge 列表中移除，并清理它的白名单命令。你电脑里的实际文件夹和代码不会被删除。")
        }
        .alert(
            projectToToggleMode?.editable == true ? "切换为只读模式？" : "开启编辑权限？",
            isPresented: Binding(
                get: { projectToToggleMode != nil },
                set: { if !$0 { projectToToggleMode = nil } }
            ),
            presenting: projectToToggleMode
        ) { project in
            Button("取消", role: .cancel) {}
            Button(project.editable ? "切为只读" : "允许编辑") {
                Task { await store.setProjectEditable(name: project.name, editable: !project.editable) }
            }
        } message: { project in
            if project.editable {
                Text("切换为只读后，Gemini 无法修改「\(project.name)」的文件，所有 task 档构建/脚本命令也会自动停用，且已保存的修改历史与恢复预览会被永久清空（不影响你磁盘上的当前代码）。请先断开 Gemini 会话。")
            } else {
                Text("开启后，Gemini 可以在你通过原生弹窗确认的前提下修改「\(project.name)」内的文件，并运行已登记的本地命令。")
            }
        }
    }
}

private struct ProjectRowView: View {
    let project: ProjectInfo
    let onSetDefault: () -> Void
    let onRequestToggleMode: () -> Void
    let onReveal: () -> Void
    let onRequestRemove: () -> Void
    let isBusy: Bool

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(systemName: project.editable ? "folder.fill.badge.gearshape" : "folder.fill")
                .font(.title2)
                .foregroundStyle(project.editable ? .green : .secondary)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(project.name)
                        .font(.headline)
                    if project.isDefault {
                        BadgePill(text: "默认", color: .blue)
                    }
                    BadgePill(
                        text: project.editable ? "允许编辑" : "只读",
                        color: project.editable ? .green : .gray
                    )
                    BadgePill(
                        text: "命令 \(project.tasksEnabled)/\(project.tasksTotal)",
                        color: .purple
                    )
                }
                Text(verbatim: project.path)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer()

            HStack(spacing: 8) {
                if !project.isDefault {
                    Button("设为默认", action: onSetDefault)
                }
                Button(project.editable ? "切为只读" : "允许编辑", action: onRequestToggleMode)
                Button("在访达中显示", action: onReveal)
                Button(role: .destructive, action: onRequestRemove) {
                    Image(systemName: "trash")
                }
                .accessibilityLabel("移除项目登记")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
        }
    }
}

struct BadgePill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
    }
}

private struct AddProjectSheet: View {
    let store: BridgeStore
    @Binding var isPresented: Bool

    @State private var folderURL: URL?
    @State private var projectName = ""
    @State private var editable = true
    @State private var makeDefault = true
    @State private var scanTasks = true
    @State private var showImporter = false
    @State private var localError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("添加本地项目")
                .font(.title2.bold())

            Form {
                HStack {
                    TextField("项目文件夹", text: Binding(
                        get: { folderURL?.path ?? "" },
                        set: { _ in }
                    ))
                    .disabled(true)
                    Button("选择文件夹…") { showImporter = true }
                }

                TextField("项目英文代号（用于 MCP 调用）", text: $projectName)
                Text("仅支持英文字母、数字、下划线 _ 和短横线 -，最长 64 位。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Toggle("允许 Gemini 修改文件（Personal Edit Mode）", isOn: $editable)
                Toggle("设为默认项目", isOn: $makeDefault)
                Toggle("添加后自动扫描并启用推荐的安全测试命令", isOn: $scanTasks)
            }
            .formStyle(.grouped)

            if let localError {
                Text(localError)
                    .font(.callout)
                    .foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("取消") { isPresented = false }
                Button("添加并保存") {
                    Task { await submit() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(folderURL == nil || store.isLoading)
            }
        }
        .padding(20)
        .frame(width: 520, height: 390)
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: [.folder],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    folderURL = url
                    projectName = ProjectNameSanitizer.suggest(from: url)
                    localError = nil
                }
            case .failure(let error):
                localError = error.localizedDescription
            }
        }
    }

    private func submit() async {
        guard let url = folderURL else {
            localError = "请先选择一个项目文件夹。"
            return
        }
        let trimmed = projectName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ProjectNameSanitizer.isValid(trimmed) else {
            localError = "项目代号只能包含英文字母、数字、_ 和 -（1–64 位）。"
            return
        }
        let errMsg = await store.addProject(
            url: url,
            name: trimmed,
            editable: editable,
            makeDefault: makeDefault,
            scanTasks: scanTasks
        )
        if let errMsg {
            localError = errMsg
        } else {
            isPresented = false
        }
    }
}
