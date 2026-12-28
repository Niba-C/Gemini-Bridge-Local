import Darwin
import Foundation

// MARK: - Bridge Installation Discovery

public struct BridgeInstallation: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let version: String
    public let prefixURL: URL

    public var isCurrent: Bool { version == "1.1.0" }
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
            guard ["1.1.0", "1.0.0", "0.9.0", "0.8.1"].contains(version) else { continue }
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

enum BridgeJSON {
    static func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(type, from: data)
    }

    static func pretty(_ data: Data) -> String {
        guard let json = try? JSONSerialization.jsonObject(with: data),
              let text = try? JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return String(decoding: data, as: UTF8.self) }
        return String(decoding: text, as: UTF8.self)
    }
}

enum WorkspaceAccess: String, Codable, CaseIterable, Sendable, Identifiable {
    case readOnly = "read_only"
    case readWrite = "read_write"
    case workspace
    var id: String { rawValue }
    var title: String { self == .workspace ? "读写与执行" : self == .readWrite ? "仅读写" : "只读" }
}

struct Engine: Decodable, Sendable {
    let kind: String
    let names: [String]

    private enum Keys: String, CodingKey { case kind, details }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Keys.self)
        kind = try container.decode(String.self, forKey: .kind)
        let map = try container.nestedContainer(keyedBy: EngineKey.self, forKey: .details)
        let labels = ["unreal": "Unreal", "blender": "Blender", "unity": "Unity", "godot": "Godot",
                      "node": "Node", "cmake": "CMake", "python": "Python"]
        names = map.allKeys.compactMap { key in
            if (try? map.decode(Bool.self, forKey: key)) == false { return nil }
            return labels[key.stringValue]
        }.sorted()
    }

    private struct EngineKey: CodingKey {
        var stringValue: String
        init?(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }
}

struct WorkspaceEntry: Identifiable, Decodable, Sendable {
    let name: String
    let root: String
    let access: WorkspaceAccess
    let label: String?
    let expiresAt: TimeInterval?
    let revertAccess: WorkspaceAccess?
    var title: String { label?.isEmpty == false ? label ?? name : name }
    let rootIdentity: String?
    let isDefault: Bool?
    let available: Bool?
    let engine: Engine?
    var id: String { name }
}

struct WorkspaceList: Decodable, Sendable {
    let workspaces: [WorkspaceEntry]
    let `default`: String?
}

struct ModuleStatus: Decodable, Sendable {
    let core: Bool
    let dcc3D: Bool
}

struct ModuleReport: Decodable, Sendable {
    let modules: ModuleStatus
    let reconnect: Bool?
}

struct PauseState: Decodable, Sendable {
    let paused: Bool
    let updatedAt: TimeInterval?
}

struct DaemonStatus: Decodable, Sendable {
    let alive: Bool
    let pid: Int?
    let version: String?
    let transportAvailable: String?
    let aquaSession: Bool?
    let installed: Bool?
    let label: String?
    let activeJobs: Int?
}

struct SnapshotQuota: Decodable, Sendable {
    let records: Int
    let maxRecords: Int
    let blobBytes: Int
    let trashBytes: Int?
    let totalBytes: Int?
    let maxBlobBytes: Int
    var usedBytes: Int { totalBytes ?? blobBytes }
    var used: String { ByteCountFormatter.string(fromByteCount: Int64(usedBytes), countStyle: .binary) }
}

struct AccessSummary: Decodable, Equatable, Sendable {
    let name: String
    let access: WorkspaceAccess
    let expiresAt: TimeInterval?
}

struct DoctorReport: Decodable, Sendable {
    let workspaces: [AccessSummary]?
    let version: String?
    let localVersion: String?
    let enabled: Bool
    let ready: Bool
    let daemon: DaemonStatus?
    let paused: Bool?
    let workspaceCount: Int?
    let projects: Int?
    let modules: ModuleStatus?
    let activeSessions: Int?
    let clientActivity: ClientActivity?
    let networkEnvKeys: [String]?
    let snapshotQuota: SnapshotQuota?
    var displayVersion: String { version ?? localVersion ?? "—" }
    var workspaceTotal: Int { workspaceCount ?? projects ?? 0 }
}

struct SnapshotSummary: Decodable, Identifiable, Sendable {
    let snapshotId: String
    let clientSessionId: String?
    let createdAt: TimeInterval
    let tool: String
    let workspace: String
    let workspaces: [String]?
    var scope: [String] { workspaces ?? [workspace] }
    var scopeText: String { scope.joined(separator: "、") }
    let summary: String
    let paths: [String]
    let totalBlobBytes: Int
    let rollbackOf: String?
    let undoable: Bool
    let snapshotWarning: String?
    var id: String { snapshotId }
    var timestamp: String { Date(timeIntervalSince1970: createdAt).formatted(date: .abbreviated, time: .standard) }
    var bytes: String { ByteCountFormatter.string(fromByteCount: Int64(totalBlobBytes), countStyle: .binary) }
}

struct SnapshotList: Decodable, Sendable {
    let snapshots: [SnapshotSummary]
    let quota: SnapshotQuota
}

struct SnapshotDetail: Decodable, Sendable {
    struct Entry: Decodable, Identifiable, Sendable {
        let action: String
        let path: String
        let relPath: String
        let workspace: String?
        let sourceWorkspace: String?
        var displayPath: String {
            let prefix = workspace.map { $0 + " / " } ?? ""
            if let from = sourceWorkspace, from != workspace {
                return from + " → " + prefix + relPath
            }
            return prefix + relPath
        }
        let beforeSize: Int
        let afterSize: Int
        let beforeSha256: String?
        let afterSha256: String?
        let movedFrom: String?
        let trashedPath: String?
        let trashFallback: String?
        let directory: Bool?
        var id: String { path }
        var title: String {
            ["created":"新建", "deleted":"删除", "modified":"修改", "moved":"移动"][action] ?? action
        }
    }
    let snapshotId: String
    let entries: [Entry]
    let rollbackOf: String?
    let snapshotWarning: String?
}

struct AgentSessionSummary: Identifiable, Decodable, Sendable {
    let sessionId: String
    let workspace: String
    let commandPreview: String
    let status: String
    let startedAt: TimeInterval
    let durationSeconds: Double
    let exitCode: Int?
    let pty: Bool
    let isDaemon: Bool
    let pid: Int?
    let output: String?
    let truncated: Bool?
    var id: String { sessionId }
    var live: Bool { status == "running" }
    var title: String {
        ["running":"运行中", "succeeded":"成功", "failed":"失败", "cancelled":"已终止",
         "interrupted":"已中断", "timed_out":"超时"][status] ?? status
    }
}

struct AgentSessions: Decodable, Sendable {
    let sessions: [AgentSessionSummary]
}

struct EditorSession: Identifiable, Decodable, Sendable {
    let sessionId: String
    let workspace: String
    let dcc: String
    let engineVersion: String?
    let pid: Int
    var id: String { sessionId }
}

struct EditorSessions: Decodable, Sendable {
    let sessions: [EditorSession]
}

struct ClientConfigSnippet: Decodable, Sendable {
    struct Server: Codable, Sendable {
        let command: String
        let args: [String]
    }
    struct Claude: Codable, Sendable {
        let mcpServers: [String: Server]
    }
    let gemini: String
    let claudeDesktop: Claude
    var claudeJSON: String {
        guard let data = try? JSONEncoder().encode(claudeDesktop) else { return "" }
        return BridgeJSON.pretty(data)
    }
}

struct ToolchainReport: Decodable, Sendable { let toolchains: [String: String?] }
struct LogTail: Decodable, Sendable { let source: String; let lines: [String] }
struct PluginResult: Decodable, Sendable { let path: String; let command: String? }
struct RollbackResult: Decodable, Sendable { let snapshotId: String; let rollbackOf: String }
struct CLIProblem: Decodable, Sendable { let error: String; let conflicts: [String]? }

struct ClientActivity: Decodable, Sendable {
    let lastSeenAt: TimeInterval?
    let lastTool: String?
    let recentCount: Int
}
struct ActivityEntry: Decodable, Identifiable, Sendable {
    let time: TimeInterval
    let tool: String
    let workspace: String?
    let target: String
    let ok: Bool
    let error: String?
    let elapsedMs: Double
    let clientSessionId: String
    var id: String { "\(clientSessionId)-\(time)-\(tool)" }
}
struct ActivityReport: Decodable, Sendable {
    let clientActivity: ClientActivity
    let activity: [ActivityEntry]
}
struct NetworkReport: Decodable, Sendable {
    let keys: [String]
    let values: [String:String]
}
struct Companion: Decodable, Sendable {
    let installed: Bool
    let installedVersion: String?
    let currentVersion: String
    let needsUpgrade: Bool
    let needsRepair: Bool?
    let userScriptConflict: Bool
    let path: String
    let command: String?
    let onlineSessions: [EditorSession]
    var badge: String {
        if userScriptConflict { return "用户脚本冲突" }
        if needsRepair == true { return "缺少加载入口" }
        guard let version = installedVersion else { return "未安装" }
        return (needsUpgrade ? "待升级 v" : "已就绪 v") + version
    }
}
struct CompanionReport: Decodable, Sendable {
    struct Row: Decodable, Sendable, Identifiable {
        let workspace: String
        let access: WorkspaceAccess
        let blender: Companion
        let unreal: Companion
        var id: String { workspace }
    }
    let workspaces: [Row]
}
struct SnapshotDiff: Decodable, Sendable {
    struct File: Decodable, Sendable {
        let relPath: String
        let diff: String?
        let kind: String
        let truncated: Bool
    }
    let entries: [File]
}
struct RollbackPreview: Decodable, Sendable {
    let snapshotCount: Int
    let commandsInWindow: Int
    let rolledBackSnapshots: [String]
    let blocking: [String]
}

enum OwnerCommand: Sendable {
    case activity, dccStatus, networkShow, networkClear, networkSet([String:String])
    case label(String, String), rebind(String, String?), temporary(String, WorkspaceAccess, Int, WorkspaceAccess)
    case importV100(String), launchBlender(String)
    case diff(String, String), preview(String), range(String, String, Bool), single(String, String, Bool)
    case input(String, String, Bool), output(String, Int)

    var stdin: Data? {
        if case let .networkSet(values) = self { return try? JSONEncoder().encode(values) }
        return nil
    }
    case doctor, workspaces, modules, pauseStatus, clientConfig, toolchain, editors, snapshots, sessions
    case enable(Bool), pause(Bool), dccModule(Bool), daemon(String)
    case add(String, String?, WorkspaceAccess, Bool), remove(String), setDefault(String), access(String, WorkspaceAccess)
    case snapshot(String), rollback(String, Bool), gc
    case session(String), kill(String), killAll
    case plugin(String, String, Bool), logs(String), importLegacy(String, Bool)

    var arguments: [String] {
        switch self {
        case .activity: return ["activity", "--limit", "100"]
        case .dccStatus: return ["dcc", "status"]
        case .networkShow: return ["network-env", "show"]
        case .networkClear: return ["network-env", "clear"]
        case .networkSet: return ["network-env", "set", "--stdin-json"]
        case let .label(name, label): return ["workspace", "set-label", name, "--", label]
        case let .rebind(name, path): return ["workspace", "rebind", name] + (path.map { [$0] } ?? [])
        case let .temporary(name, access, ttl, revert):
            return ["workspace", "set-access", name, access.rawValue, "--ttl-minutes", String(ttl), "--revert-access", revert.rawValue]
        case let .importV100(path): return ["import-v100", path]
        case let .launchBlender(name): return ["dcc", "launch-blender", "--workspace", name]
        case let .diff(id, path): return ["snapshot", "diff", id, "--path=" + path]
        case .preview(let id): return ["snapshot", "preview", id]
        case let .range(id, head, force):
            return ["snapshot", "rollback", "--to-snapshot", id, "--expected-head", head] + (force ? ["--force"] : [])
        case let .single(id, path, force):
            return ["snapshot", "rollback", id, "--path=" + path] + (force ? ["--force"] : [])
        case let .output(id, lines): return ["session", "show", id, "--tail", String(lines)]
        case let .input(id, text, newline):
            return ["session", "input", id] + (newline ? ["--newline"] : []) + ["--", text]
        case .doctor: return ["doctor"]
        case .workspaces: return ["workspace", "list", "--detail"]
        case .modules: return ["module", "list"]
        case .pauseStatus: return ["pause-status"]
        case .clientConfig: return ["client-config"]
        case .toolchain: return ["toolchain"]
        case .editors: return ["dcc", "sessions"]
        case .snapshots: return ["snapshot", "list", "--limit", "200"]
        case .sessions: return ["session", "list", "--limit", "100"]
        case .enable(let value): return [value ? "enable" : "disable"]
        case .pause(let value): return [value ? "pause" : "resume"]
        case .dccModule(let value): return ["module", value ? "enable" : "disable", "dcc_3d"]
        case .daemon(let verb): return ["daemon", verb]
        case let .add(path, name, access, useDefault):
            return ["workspace", "add", path, "--access", access.rawValue]
                + (name.map { ["--name", $0] } ?? []) + (useDefault ? ["--default"] : [])
        case .remove(let name): return ["workspace", "remove", name]
        case .setDefault(let name): return ["workspace", "set-default", name]
        case let .access(name, value): return ["workspace", "set-access", name, value.rawValue]
        case .snapshot(let id): return ["snapshot", "show", id]
        case let .rollback(id, force): return ["snapshot", "rollback", id] + (force ? ["--force"] : [])
        case .gc: return ["snapshot", "gc"]
        case .session(let id): return ["session", "show", id, "--tail", "80"]
        case .kill(let id): return ["session", "kill", id]
        case .killAll: return ["session", "kill-all"]
        case let .plugin(name, dcc, install):
            return ["dcc", install ? "install-plugin" : "uninstall-plugin", "--workspace", name, "--dcc", dcc]
        case .logs(let name): return ["logs", name, "--tail", "100"]
        case let .importLegacy(path, dcc):
            return ["import-v090", path] + (dcc ? ["--enable-dcc-3d"] : [])
        }
    }
}
