import Darwin
import Foundation

// MARK: - Bridge Installation Discovery

public struct BridgeInstallation: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let version: String
    public let prefixURL: URL

    public var bridgeURL: URL { prefixURL.appendingPathComponent("bridge") }
    public var geminiURL: URL { prefixURL.appendingPathComponent("gemini") }

    public init(name: String, version: String, prefixURL: URL) {
        self.id = prefixURL.path
        self.name = name
        self.version = version
        self.prefixURL = prefixURL
    }
}

public enum BridgePrefixDiscovery {
    private static let prefixName = "gemini-bridge-local-v"

    public static func discover(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        fileManager: FileManager = .default
    ) -> [BridgeInstallation] {
        let shareDir = homeDirectory.appendingPathComponent(".local/share", isDirectory: true)
        guard let entries = try? fileManager.contentsOfDirectory(
            at: shareDir,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }

        var found: [BridgeInstallation] = []
        let myUID = getuid()
        for entry in entries {
            let name = entry.lastPathComponent
            guard name.hasPrefix(prefixName) else { continue }
            let version = String(name.dropFirst(prefixName.count))
            // Manager GUI requires CLI additions introduced in v0.7.0
            guard compareVersions(version, "0.7.0") != .orderedAscending else { continue }
            guard isTrustedDir(entry.path, uid: myUID) else { continue }
            let markerPath = entry.appendingPathComponent(".local-rc").path
            let bridgePath = entry.appendingPathComponent("bridge").path
            let geminiPath = entry.appendingPathComponent("gemini").path
            guard isTrustedFile(markerPath, uid: myUID, executable: false),
                  isTrustedFile(bridgePath, uid: myUID, executable: true),
                  isTrustedFile(geminiPath, uid: myUID, executable: true) else {
                continue
            }
            let expectedMarker = "gemini-bridge-local/\(version)/1\n"
            guard let actualMarker = try? String(contentsOfFile: markerPath, encoding: .utf8),
                  actualMarker == expectedMarker else {
                continue
            }
            found.append(BridgeInstallation(name: name, version: version, prefixURL: entry))
        }

        return found.sorted { lhs, rhs in
            compareVersions(lhs.version, rhs.version) == .orderedDescending
        }
    }

    private static func isTrustedDir(_ path: String, uid: uid_t) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        let type = st.st_mode & S_IFMT
        return type == S_IFDIR && st.st_uid == uid && (st.st_mode & 0o077) == 0
    }

    private static func isTrustedFile(_ path: String, uid: uid_t, executable: Bool) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        let type = st.st_mode & S_IFMT
        guard type == S_IFREG && st.st_uid == uid && (st.st_mode & 0o077) == 0 && st.st_nlink == 1 else {
            return false
        }
        return !executable || (st.st_mode & 0o100) != 0
    }

    public static func compareVersions(_ a: String, _ b: String) -> ComparisonResult {
        let aParts = a.split(whereSeparator: { $0 == "." || $0 == "-" }).map { Int($0) }
        let bParts = b.split(whereSeparator: { $0 == "." || $0 == "-" }).map { Int($0) }
        let count = max(aParts.count, bParts.count)
        for i in 0..<count {
            let av = i < aParts.count ? (aParts[i] ?? -1) : 0
            let bv = i < bParts.count ? (bParts[i] ?? -1) : 0
            if av != bv {
                return av < bv ? .orderedAscending : .orderedDescending
            }
        }
        return a.compare(b)
    }
}

// MARK: - Command Line Splitter (No Shell)

public enum CommandLineSplitError: Error, LocalizedError, Equatable {
    case unclosedQuote
    case trailingEscape
    case emptyCommand

    public var errorDescription: String? {
        switch self {
        case .unclosedQuote:
            return "命令中存在未闭合的引号（' 或 \"）。"
        case .trailingEscape:
            return "命令末尾存在未完成的反斜杠转义（\\）。"
        case .emptyCommand:
            return "请输入要登记的命令。"
        }
    }
}

public enum CommandLineSplitter {
    public static func split(_ input: String) throws -> [String] {
        var args: [String] = []
        var current = ""
        var inToken = false
        var quote: Character? = nil
        var escaped = false

        let chars = Array(input)
        var idx = 0
        while idx < chars.count {
            let ch = chars[idx]
            if escaped {
                current.append(ch)
                inToken = true
                escaped = false
                idx += 1
                continue
            }
            if let q = quote {
                // POSIX double-quote backslash only escapes ", \, $, `
                if q == "\"" && ch == "\\" {
                    if idx + 1 >= chars.count { throw CommandLineSplitError.trailingEscape }
                    let nxt = chars[idx + 1]
                    if nxt == "\"" || nxt == "\\" || nxt == "$" || nxt == "`" {
                        current.append(nxt)
                        idx += 2
                        continue
                    }
                    current.append(ch)
                    idx += 1
                    continue
                } else if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
                idx += 1
                continue
            }
            if ch == "\\" {
                escaped = true
                inToken = true
                idx += 1
                continue
            }
            if ch == "'" || ch == "\"" {
                quote = ch
                inToken = true
                idx += 1
                continue
            }
            if ch.isWhitespace {
                if inToken {
                    args.append(current)
                    current = ""
                    inToken = false
                }
                idx += 1
                continue
            }
            current.append(ch)
            inToken = true
            idx += 1
        }

        if escaped { throw CommandLineSplitError.trailingEscape }
        if quote != nil { throw CommandLineSplitError.unclosedQuote }
        if inToken { args.append(current) }
        if args.isEmpty { throw CommandLineSplitError.emptyCommand }
        return args
    }
}

// MARK: - Project Name Sanitizer

public enum ProjectNameSanitizer {
    public static func suggest(from folderURL: URL) -> String {
        let raw = folderURL.lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
        var out = ""
        var lastWasSep = false
        for scalar in raw.unicodeScalars {
            let v = scalar.value
            let isASCIIAlnum = (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122)
            if isASCIIAlnum {
                out.append(Character(scalar))
                lastWasSep = false
            } else if scalar == "_" || scalar == "-" || scalar == " " || scalar == "." {
                if !out.isEmpty && !lastWasSep {
                    out.append(scalar == "-" ? "-" : "_")
                    lastWasSep = true
                }
            }
        }
        let trimmed = out.trimmingCharacters(in: CharacterSet(charactersIn: "_-"))
        let capped = String(trimmed.prefix(64))
        return capped.isEmpty ? "local_project" : capped
    }

    public static func isValid(_ name: String) -> Bool {
        guard let first = name.unicodeScalars.first, name.count <= 64 else { return false }
        let fv = first.value
        guard (fv >= 48 && fv <= 57) || (fv >= 65 && fv <= 90) || (fv >= 97 && fv <= 122) else {
            return false
        }
        return name.unicodeScalars.allSatisfy { s in
            let v = s.value
            return (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122) || v == 95 || v == 45
        }
    }

    public static func isValidTaskID(_ id: String) -> Bool {
        guard let first = id.unicodeScalars.first, id.count <= 48 else { return false }
        let fv = first.value
        guard (fv >= 48 && fv <= 57) || (fv >= 97 && fv <= 122) else { return false }
        return id.unicodeScalars.allSatisfy { s in
            let v = s.value
            return (v >= 48 && v <= 57) || (v >= 97 && v <= 122) || v == 95 || v == 45
        }
    }
}

// MARK: - Typed Bridge JSON Models

public struct DoctorReport: Codable, Sendable, Equatable {
    public let profile: String
    public let localVersion: String
    public let backend: String
    public let mcp: String
    public let enabled: Bool
    public let projects: Int
    public let tasks: Int
    public let ready: Bool
    public let lifecycle: String
    public let editableProjects: [String]?
    public let readOnlyProjects: [String]?

    enum CodingKeys: String, CodingKey {
        case profile, backend, mcp, enabled, projects, tasks, ready, lifecycle
        case localVersion = "local_version"
        case editableProjects = "editable_projects"
        case readOnlyProjects = "read_only_projects"
    }
}

public struct ProjectDetailEntry: Codable, Sendable, Equatable {
    public let mode: String
    public let editable: Bool
    public let path: String
    public let generation: String
    public let tasksTotal: Int
    public let tasksEnabled: Int

    enum CodingKeys: String, CodingKey {
        case mode, editable, path, generation
        case tasksTotal = "tasks_total"
        case tasksEnabled = "tasks_enabled"
    }
}

public struct ProjectsDetailResponse: Codable, Sendable, Equatable {
    public let defaultProject: String?
    public let projects: [String: ProjectDetailEntry]

    enum CodingKeys: String, CodingKey {
        case defaultProject = "default"
        case projects
    }
}

public struct ProjectInfo: Identifiable, Sendable, Equatable {
    public var id: String { name }
    public let name: String
    public let path: String
    public let editable: Bool
    public let isDefault: Bool
    public let generation: String
    public let tasksTotal: Int
    public let tasksEnabled: Int
}

public struct ProjectMutationResponse: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let editable: Bool?
    public let changed: Bool?
    public let reason: String?
    public let zhMessage: String?
    public let disabledTasks: [String]?

    enum CodingKeys: String, CodingKey {
        case status, project, editable, changed, reason
        case zhMessage = "zh_message"
        case disabledTasks = "disabled_tasks"
    }
}

public struct PresetTask: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let description: String
    public let argv: [String]
    public let tier: String
    public let riskLevel: String?
    public let enabled: Bool
    public let timeoutSeconds: Int?
    public let targetPathMode: String?

    enum CodingKeys: String, CodingKey {
        case id, title, description, argv, tier, enabled
        case riskLevel = "risk_level"
        case timeoutSeconds = "timeout_seconds"
        case targetPathMode = "target_path_mode"
    }
}

public struct TaskListResponse: Codable, Sendable, Equatable {
    public let status: String
    public let projects: [String: [PresetTask]]
}

public struct ScannedRecommendation: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let description: String
    public let tier: String
    public let riskLevel: String
    public let commandSummary: String
    public let argv: [String]?
    public let targetPathMode: String?
    public let timeoutSeconds: Int?
    public let defaultEnabled: Bool?

    enum CodingKeys: String, CodingKey {
        case id, title, description, tier, argv
        case riskLevel = "risk_level"
        case commandSummary = "command_summary"
        case targetPathMode = "target_path_mode"
        case timeoutSeconds = "timeout_seconds"
        case defaultEnabled = "default_enabled"
    }
}

public struct ScannedSkipped: Codable, Identifiable, Sendable, Equatable {
    public var id: String { "\(taskID)-\(command)" }
    public let taskID: String
    public let command: String
    public let reason: String

    enum CodingKeys: String, CodingKey {
        case taskID = "id"
        case command, reason
    }
}

public struct TaskScanResponse: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let detectedStacks: [String]?
    public let recommended: [ScannedRecommendation]?
    public let skipped: [ScannedSkipped]?
    public let added: [String]?
    public let addedEnabled: [String]?
    public let addedDisabled: [String]?
    public let skippedExisting: [String]?

    enum CodingKeys: String, CodingKey {
        case status, project, recommended, skipped, added
        case detectedStacks = "detected_stacks"
        case addedEnabled = "added_enabled"
        case addedDisabled = "added_disabled"
        case skippedExisting = "skipped_existing"
    }
}

public struct TaskMutationResponse: Codable, Sendable, Equatable {
    public let status: String
    public let reason: String?
    public let riskLevel: String?
    public let tier: String?
    public let zhMessage: String?

    enum CodingKeys: String, CodingKey {
        case status, reason, tier
        case riskLevel = "risk_level"
        case zhMessage = "zh_message"
    }
}

public struct DiagnosticSummary: Codable, Sendable, Equatable {
    public let errors: Int
    public let warnings: Int
    public let info: Int
    public let total: Int
}

public struct VerificationBoundary: Codable, Sendable, Equatable {
    public let scope: String
    public let staticCheckStatus: String
    public let runtimeVerified: Bool
    public let functionalTestsVerified: Bool
    public let note: String

    enum CodingKeys: String, CodingKey {
        case scope, note
        case staticCheckStatus = "static_check_status"
        case runtimeVerified = "runtime_verified"
        case functionalTestsVerified = "functional_tests_verified"
    }
}

public struct DiagnosticFinding: Codable, Identifiable, Sendable, Equatable {
    public var id: String { "\(category)|\(code)|\(path)|\(line ?? 0)|\(column ?? 0)|\(detail ?? "")" }
    public let category: String
    public let severity: String
    public let code: String
    public let path: String
    public let line: Int?
    public let column: Int?
    public let detail: String?
}

public struct DiagnosticTestReport: Codable, Identifiable, Sendable, Equatable {
    public var id: String { path }
    public let path: String
    public let format: String
    public let total: Int
    public let passed: Int
    public let failed: Int
    public let errors: Int
    public let skipped: Int
    public let failedCases: [String]?

    enum CodingKeys: String, CodingKey {
        case path, format, total, passed, failed, errors, skipped
        case failedCases = "failed_cases"
    }
}

public struct DiagnoseReport: Codable, Sendable, Equatable {
    public let project: String
    public let categoriesChecked: [String]
    public let filesChecked: Int
    public let summary: DiagnosticSummary
    public let verificationBoundary: VerificationBoundary
    public let findings: [DiagnosticFinding]
    public let findingsTruncated: Bool
    public let testReports: [DiagnosticTestReport]

    enum CodingKeys: String, CodingKey {
        case project, summary, findings
        case categoriesChecked = "categories_checked"
        case filesChecked = "files_checked"
        case verificationBoundary = "verification_boundary"
        case findingsTruncated = "findings_truncated"
        case testReports = "test_reports"
    }
}

public struct ChangePlanSummary: Codable, Identifiable, Sendable, Equatable {
    public var id: String { planID }
    public let planID: String
    public let planState: String
    public let stepCount: Int
    public let verifiedCount: Int

    enum CodingKeys: String, CodingKey {
        case planID = "plan_id"
        case planState = "plan_state"
        case stepCount = "step_count"
        case verifiedCount = "verified_count"
    }
}

public struct HistoryListResponse: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let reason: String?
    public let plans: [ChangePlanSummary]?
}

public struct HistoryStepItem: Codable, Identifiable, Sendable, Equatable {
    public var id: Int { index }
    public let index: Int
    public let kind: String?
    public let path: String?
    public let status: String?
    public let stage: String?
}

public struct HistoryShowResponse: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let planID: String?
    public let planState: String?
    public let reason: String?
    public let items: [HistoryStepItem]?

    enum CodingKeys: String, CodingKey {
        case status, project, reason, items
        case planID = "plan_id"
        case planState = "plan_state"
    }
}

public struct RestorePreviewResponse: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let planID: String?
    public let index: Int?
    public let path: String?
    public let readOnly: Bool?
    public let diff: String?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case status, project, index, path, diff, reason
        case planID = "plan_id"
        case readOnly = "read_only"
    }
}

public struct LogsResponse: Codable, Sendable, Equatable {
    public let status: String
    public let lines: [String]
    public let zhMessage: String?

    enum CodingKeys: String, CodingKey {
        case status, lines
        case zhMessage = "zh_message"
    }
}

public struct ToolchainRuntime: Codable, Identifiable, Sendable, Equatable {
    public var id: String { "\(name)-\(path)" }
    public let name: String
    public let available: Bool
    public let version: String?
    public let path: String
    public let source: String
}

public struct ToolchainPackageManager: Codable, Sendable, Equatable {
    public let detected: String?
    public let lockfiles: [String]
}

public struct ToolchainReport: Codable, Sendable, Equatable {
    public let status: String
    public let project: String?
    public let editable: Bool?
    public let discoveredBinDirs: [String]
    public let runtimes: [ToolchainRuntime]
    public let detectedStacks: [String]?
    public let packageManager: ToolchainPackageManager?

    enum CodingKeys: String, CodingKey {
        case status, project, editable, runtimes
        case discoveredBinDirs = "discovered_bin_dirs"
        case detectedStacks = "detected_stacks"
        case packageManager = "package_manager"
    }
}
