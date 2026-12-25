import SwiftUI

struct DiagnosticsView: View {
    let store: BridgeStore
    @State private var severityFilter = "all"
    @State private var selectedCategories: Set<String> = []

    private let allCategories: [(id: String, label: String)] = [
        ("syntax", "语法"),
        ("python", "Python"),
        ("js_ts", "JS/TS"),
        ("config", "配置"),
        ("web", "网页资源"),
        ("integrity", "完整性"),
        ("reports", "测试报告"),
    ]

    private var activeProject: String? {
        store.selectedDiagnoseProject ?? store.projects.first?.name
    }

    private var filteredFindings: [DiagnosticFinding] {
        guard let report = store.diagnoseReport else { return [] }
        if severityFilter == "all" { return report.findings }
        return report.findings.filter { $0.severity == severityFilter }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerBar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    categoryChips
                    if let report = store.diagnoseReport {
                        boundaryBanner(report)
                        summaryBar(report)
                        findingsSection(report)
                        if !report.testReports.isEmpty {
                            reportsSection(report.testReports)
                        }
                    } else {
                        ContentUnavailableView(
                            "尚未运行静态体检",
                            systemImage: "stethoscope",
                            description: Text("点击右上角「运行静态体检」，零执行扫完 Python、JS/TS、JSON、TOML、YAML、HTML/CSS 与配置一致性。")
                        )
                    }
                }
                .padding(20)
            }
        }
        .navigationTitle("静态体检")
    }

    private var headerBar: some View {
        HStack(spacing: 12) {
            Picker("项目", selection: Binding(
                get: { activeProject },
                set: {
                    store.selectedDiagnoseProject = $0
                    store.diagnoseReport = nil
                }
            )) {
                ForEach(store.projects) { p in
                    Text(p.name).tag(Optional(p.name))
                }
            }
            .frame(maxWidth: 220)

            Spacer()

            Button {
                if let project = activeProject {
                    Task { await store.runDiagnose(project: project, categories: Array(selectedCategories).sorted()) }
                }
            } label: {
                Label(store.isLoading ? "体检中…" : "运行静态体检", systemImage: "play.fill")
            }
            .buttonStyle(.borderedProminent)
            .disabled(activeProject == nil || store.isLoading)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }

    private var categoryChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Text("检查范围：")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("全部") { selectedCategories.removeAll() }
                    .buttonStyle(.bordered)
                    .tint(selectedCategories.isEmpty ? .accentColor : .secondary)
                    .controlSize(.small)
                ForEach(allCategories, id: \.id) { cat in
                    let on = selectedCategories.contains(cat.id)
                    Button(cat.label) {
                        if on { selectedCategories.remove(cat.id) } else { selectedCategories.insert(cat.id) }
                    }
                    .buttonStyle(.bordered)
                    .tint(on ? .accentColor : .secondary)
                    .controlSize(.small)
                }
            }
        }
    }

    private func boundaryBanner(_ report: DiagnoseReport) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(.blue)
            Text("边界说明：静态体检仅检查代码和配置文件本身（不运行项目代码）。静态检查通过 ≠ 程序已运行成功 ≠ 功能测试已通过。如需真正跑测试，请让 Gemini 调用 run_project_check。")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    private func summaryBar(_ report: DiagnoseReport) -> some View {
        HStack(spacing: 12) {
            Text("已检查 \(report.filesChecked) 个文件").font(.callout.bold())
            BadgePill(text: "错误 \(report.summary.errors)", color: report.summary.errors > 0 ? .red : .green)
            BadgePill(text: "警告 \(report.summary.warnings)", color: report.summary.warnings > 0 ? .orange : .green)
            BadgePill(text: "提示 \(report.summary.info)", color: .blue)
            Spacer()
            Picker("筛选", selection: $severityFilter) {
                Text("全部").tag("all")
                Text("仅错误").tag("error")
                Text("仅警告").tag("warning")
            }
            .pickerStyle(.segmented)
            .frame(width: 220)
        }
    }

    private func findingsSection(_ report: DiagnoseReport) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if filteredFindings.isEmpty {
                Label("当前筛选下没有发现问题", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
            } else {
                if report.findingsTruncated {
                    Label("结果超过单次显示上限（共 \(report.summary.total) 条），已按严重程度优先截断。", systemImage: "ellipsis.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(8)
                }
                ForEach(Array(filteredFindings.enumerated()), id: \.offset) { _, f in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: f.severity == "error" ? "xmark.circle.fill" : (f.severity == "warning" ? "exclamationmark.triangle.fill" : "info.circle"))
                            .foregroundStyle(f.severity == "error" ? .red : (f.severity == "warning" ? .orange : .blue))
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(verbatim: f.line.map { "\(f.path):\($0)" } ?? f.path)
                                    .font(.system(.subheadline, design: .monospaced).bold())
                                    .textSelection(.enabled)
                                BadgePill(text: "\(f.category)/\(f.code)", color: .secondary)
                            }
                            if let detail = f.detail, !detail.isEmpty {
                                Text(verbatim: detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                        Spacer()
                    }
                    .padding(12)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private func reportsSection(_ reports: [DiagnosticTestReport]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("项目内已有测试报告")
                .font(.headline)
            ForEach(reports) { rep in
                HStack {
                    Text(verbatim: rep.path).font(.system(.caption, design: .monospaced))
                    BadgePill(text: rep.format, color: .secondary)
                    Spacer()
                    Text("总计 \(rep.total) · 通过 \(rep.passed) · 失败 \(rep.failed) · 错误 \(rep.errors)")
                        .font(.caption)
                }
                .padding(10)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }
}
