import Darwin
import Foundation

// MARK: - Bridge Installation Discovery

public struct BridgeInstallation: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let version: String
    public let prefixURL: URL

    public var isCurrent: Bool { version == "1.3.0" }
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
            guard ["1.3.0", "1.2.0", "1.1.0", "1.0.0", "0.9.0", "0.8.1"].contains(version) else { continue }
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
    let allowRoExec: Bool?
    let sandboxPresets: [String]?
    let allowLocalhost: Bool?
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
    let remote: Bool?
    var remoteEnabled: Bool { remote == true }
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

struct SandboxStatus: Decodable, Sendable {
    let backend: String
    let seatbeltOk: Bool
    let logStreamOk: Bool
    let proxyOk: Bool
    let pendingApprovals: Int
    let activeLeases: Int
    let activeL3Leases: Int
}

struct SandboxViolation: Decodable, Sendable, Identifiable {
    let source: String
    let operation: String
    let target: String
    let process: String
    var id: String { "\(source)-\(operation)-\(target)-\(process)" }
}

struct SuggestedElevation: Decodable, Sendable {
    let level: String
    let scopeType: String
    let target: String
    let highRisk: Bool?
    let hardProtected: Bool?
    let reason: String?
}

struct SandboxLease: Decodable, Sendable, Identifiable {
    let leaseId: String
    let workspace: String
    let level: String
    let scopeType: String
    let target: String
    let createdAt: TimeInterval
    let expiresAt: TimeInterval
    let grantedBy: String?
    var id: String { leaseId }
    var scopeTitle: String {
        ["preset": "预设", "net_domain": "域名", "fs_write": "目录写入", "unsandboxed": "免沙箱", "remote": "远端 SSH"][scopeType] ?? scopeType
    }
}

struct LeaseList: Decodable, Sendable {
    let leases: [SandboxLease]
}

struct ApprovalTicket: Decodable, Sendable, Identifiable {
    let ticketId: String
    let workspace: String
    let cwd: String
    let commandPreview: String
    let commandFull: String?
    let commandFullLength: Int?
    let commandTruncated: Bool?
    let envOverrides: [String: String]?
    let scopeType: String
    let target: String
    let riskLevel: String
    let reason: String
    let requestedTtlMinutes: Int?
    let status: String
    let decisionMode: String?
    let leaseId: String?
    let violations: [SandboxViolation]?
    let createdAt: TimeInterval
    let expiresAt: TimeInterval
    var id: String { ticketId }
    var scopeTitle: String {
        ["preset": "工具预设", "net_domain": "域名放行", "fs_write": "目录写入", "unsandboxed": "L3 免沙箱", "remote": "远端 SSH"][scopeType] ?? scopeType
    }
}

struct ApprovalList: Decodable, Sendable {
    let approvals: [ApprovalTicket]
}

struct AccessSummary: Decodable, Equatable, Sendable {
    let name: String
    let access: WorkspaceAccess
    let expiresAt: TimeInterval?
    let allowRoExec: Bool?
    let sandboxPresets: [String]?
    let allowLocalhost: Bool?
}

struct RemoteStatusSummary: Decodable, Sendable {
    let enabled: Bool?
    let hostCount: Int
    let enabledHosts: Int
    let lockedHosts: [String]
    let activeJobs: Int
    let activeRemoteLeases: Int
    let managerOnline: Bool
    let failClosedWhenManagerOffline: Bool
}

struct RemoteRootInfo: Decodable, Sendable {
    let access: String
    let allowedExtensions: [String]
}

struct RemoteServiceInfo: Decodable, Sendable {
    let profile: String
    let port: Int
}

struct RemoteTemplateInfo: Decodable, Sendable {
    let description: String
}

struct RemoteHostSummary: Decodable, Sendable, Identifiable {
    let hostId: String
    let displayName: String
    let osFamily: String
    let enabled: Bool
    let locked: Bool
    let lockReason: String?
    let addresses: [String]
    let allowedCidrs: [String]
    let port: Int
    let hostKeySha256: String
    let configSha256: String
    let profiles: [String]
    let roots: [String: RemoteRootInfo]
    let services: [String: RemoteServiceInfo]
    let templates: [String: RemoteTemplateInfo]
    let activeLeases: Int
    var id: String { hostId }
}

struct RemoteHostsReport: Decodable, Sendable {
    let hosts: [RemoteHostSummary]
    let summary: RemoteStatusSummary
}

struct RemoteInitScriptResult: Decodable, Sendable {
    let hostId: String
    let osFamily: String
    let filename: String
    let script: String
    let workerPublicKey: String
    let sftpPublicKey: String
}

struct RemotePairResult: Decodable, Sendable {
    let hostId: String
    let osFamily: String
    let hostKeySha256: String
    let addresses: [String]
    let allowedCidrs: [String]
    let configSha256: String
}

struct RemoteTestCheck: Decodable, Sendable, Identifiable {
    let name: String
    let ok: Bool
    let detail: String
    var id: String { name }
}

struct RemoteTestReport: Decodable, Sendable {
    let hostId: String
    let ok: Bool
    let checks: [RemoteTestCheck]
}

struct RemoteKillResult: Decodable, Sendable {
    let ok: Bool
    let hostId: String?
    let revokedLeases: Int
    let lockedHosts: [String]
    let cancelledJobs: Int
    let closedConnections: Int
    let interruptedServices: [String]
    let elapsedMs: Double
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
    let sandbox: SandboxStatus?
    let remote: RemoteStatusSummary?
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
    let sandboxLevel: String?
    let sandboxBlocked: Bool?
    let attribution: String?
    let sandboxViolations: [SandboxViolation]?
    let suggestedElevation: SuggestedElevation?
    let sandboxWarning: String?
    var id: String { sessionId }
    var live: Bool { status == "running" }
    var title: String {
        ["running":"运行中", "succeeded":"成功", "failed":"失败", "cancelled":"已终止",
         "interrupted":"已中断", "timed_out":"超时", "sandbox_blocked":"沙箱拦截"][status] ?? status
    }
    var sandboxBadge: String? {
        switch sandboxLevel {
        case "L0": "L0 只读"
        case "L1": "L1 沙箱"
        case "L2": "L2 开小口"
        case "L3": "L3 免沙箱"
        default: nil
        }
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

struct LocalSubnet: Identifiable, Equatable, Sendable {
    let interface: String
    let address: String
    let cidr: String
    let isPhysicalLAN: Bool
    var id: String { "\(interface)-\(cidr)" }
}

enum RemoteCIDRHelper {
    static func parse(_ raw: String) -> [String] {
        var out: [String] = []
        var seen: Set<String> = []
        let seps = CharacterSet(charactersIn: ",，; \t\r\n")
        for piece in raw.components(separatedBy: seps) {
            let trimmed = piece.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && seen.insert(trimmed).inserted {
                out.append(trimmed)
            }
        }
        return out
    }

    static func formatIPv4Address(_ ipHostOrder: UInt32) -> String {
        "\((ipHostOrder >> 24) & 0xFF).\((ipHostOrder >> 16) & 0xFF).\((ipHostOrder >> 8) & 0xFF).\(ipHostOrder & 0xFF)"
    }

    static func formatIPv4CIDR(ipHostOrder: UInt32, maskHostOrder: UInt32) -> String? {
        let inv = ~maskHostOrder
        guard (inv & (inv &+ 1)) == 0 else { return nil }
        let prefixLen = maskHostOrder.nonzeroBitCount
        guard (8...32).contains(prefixLen) else { return nil }
        if (ipHostOrder >> 24) == 127 { return nil }
        if (ipHostOrder >> 16) == 0xA9FE { return nil }
        let network = ipHostOrder & maskHostOrder
        guard network != 0 else { return nil }
        return "\(formatIPv4Address(network))/\(prefixLen)"
    }

    static func detectLocalSubnets() -> [LocalSubnet] {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return [] }
        defer { freeifaddrs(first) }
        var candidates: [LocalSubnet] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let iface = current.pointee
            let flags = iface.ifa_flags
            guard (flags & UInt32(IFF_UP)) != 0,
                  (flags & UInt32(IFF_RUNNING)) != 0,
                  (flags & UInt32(IFF_LOOPBACK)) == 0,
                  let addrPtr = iface.ifa_addr,
                  let maskPtr = iface.ifa_netmask,
                  Int32(addrPtr.pointee.sa_family) == AF_INET,
                  Int32(maskPtr.pointee.sa_family) == AF_INET else {
                continue
            }
            let ipHostOrder = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
            }
            let maskHostOrder = maskPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
            }
            guard let cidr = formatIPv4CIDR(ipHostOrder: ipHostOrder, maskHostOrder: maskHostOrder) else {
                continue
            }
            let name = String(cString: iface.ifa_name)
            candidates.append(LocalSubnet(
                interface: name,
                address: formatIPv4Address(ipHostOrder),
                cidr: cidr,
                isPhysicalLAN: name.hasPrefix("en")
            ))
        }
        candidates.sort { lhs, rhs in
            if lhs.isPhysicalLAN != rhs.isPhysicalLAN { return lhs.isPhysicalLAN && !rhs.isPhysicalLAN }
            if lhs.interface != rhs.interface { return lhs.interface < rhs.interface }
            return lhs.cidr < rhs.cidr
        }
        var seen: Set<String> = []
        return candidates.filter { seen.insert($0.cidr).inserted }
    }

    static func defaultCIDRText(from subnets: [LocalSubnet] = detectLocalSubnets()) -> String {
        subnets.first?.cidr ?? "192.168.1.0/24"
    }

    static func validate(_ cidrs: [String]) -> String? {
        guard !cidrs.isEmpty else {
            return "请至少填写一个允许的源网段 (CIDR)"
        }
        for raw in cidrs {
            if raw.hasPrefix("-") {
                return "CIDR 不能以 '-' 开头：\(raw)"
            }
            let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let prefix = Int(parts[1]),
                  !parts[0].isEmpty else {
                return "CIDR 格式无效（示例：192.168.137.0/24）：\(raw)"
            }
            let host = String(parts[0])
            var v4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                guard (8...32).contains(prefix) else {
                    return "IPv4 网段前缀必须在 /8 到 /32 之间：\(raw)"
                }
                continue
            }
            var v6 = in6_addr()
            if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
                guard (32...128).contains(prefix) else {
                    return "IPv6 网段前缀必须在 /32 到 /128 之间：\(raw)"
                }
                continue
            }
            return "无效的 IP 地址：\(raw)"
        }
        return nil
    }
}

enum OwnerCommand: Sendable {
    case activity, dccStatus, networkShow, networkClear, networkSet([String:String])
    case label(String, String), rebind(String, String?), temporary(String, WorkspaceAccess, Int, WorkspaceAccess)
    case importV100(String), importV110(String), importV120(String), launchBlender(String)
    case remoteModule(Bool)
    case remoteList
    case remoteInitScript(String, String, [String], String, String?, Int, Bool, [String])
    case remotePair(String, [String], String?, String?)
    case remoteRemove(String, Bool)
    case remoteTest(String)
    case remoteLock(String, String?)
    case remoteUnlock(String)
    case remoteKill(String?)
    case remoteGrant(String, String, Int)
    case workspaceRoExec(String, Bool), workspaceSandbox(String, [String]?, Bool?)
    case sandboxStatus, sandboxLeases(String?), sandboxGrant(String, String, String, Int)
    case sandboxRevoke(String), sandboxRevokeAll(String?)
    case approvals(Bool), approveTicket(String, String, Int?), denyTicket(String, Bool)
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
        case let .importV110(path): return ["import-v110", path]
        case let .importV120(path): return ["import-v120", path]
        case .remoteModule(let value): return ["module", value ? "enable" : "disable", "remote"]
        case .remoteList: return ["remote", "list", "--heartbeat"]
        case let .remoteInitScript(hostId, osFamily, cidrs, preset, exchangeDir, comfyPort, keepCurrentUser, allowAdminUsers):
            var args = ["remote", "init-script", "--os=\(osFamily)", "--preset=\(preset)", "--comfy-port=\(comfyPort)"]
            for c in cidrs { args.append("--cidr=\(c)") }
            if let exchangeDir, !exchangeDir.isEmpty { args.append("--exchange-dir=\(exchangeDir)") }
            if !keepCurrentUser { args.append("--no-keep-current-user") }
            for u in allowAdminUsers where !u.isEmpty { args.append("--allow-admin-user=\(u)") }
            args += ["--", hostId]
            return args
        case let .remotePair(code, cidrs, displayName, hostId):
            var args = ["remote", "pair"]
            for c in cidrs { args.append("--cidr=\(c)") }
            if let displayName, !displayName.isEmpty { args.append("--display-name=\(displayName)") }
            if let hostId, !hostId.isEmpty { args.append("--host-id=\(hostId)") }
            args += ["--", code]
            return args
        case let .remoteRemove(hostId, deleteKeys):
            return ["remote", "remove"] + (deleteKeys ? ["--delete-keys"] : []) + ["--", hostId]
        case let .remoteTest(hostId): return ["remote", "test", "--", hostId]
        case let .remoteLock(hostId, reason):
            return ["remote", "lock"] + (reason.map { ["--reason=\($0)"] } ?? []) + ["--", hostId]
        case let .remoteUnlock(hostId): return ["remote", "unlock", "--", hostId]
        case let .remoteKill(hostId):
            return ["remote", "kill"] + (hostId.map { ["--host-id=\($0)"] } ?? [])
        case let .remoteGrant(hostId, target, ttl):
            return ["remote", "grant", "--target=\(target)", "--ttl-minutes=\(ttl)", "--", hostId]
        case let .workspaceRoExec(name, enabled): return ["workspace", "set-ro-exec", name, enabled ? "on" : "off"]
        case let .workspaceSandbox(name, presets, allowLocalhost):
            var args = ["workspace", "set-sandbox", name]
            if let presets {
                if presets.isEmpty { args.append("--clear-presets") }
                else { for p in presets { args += ["--preset", p] } }
            }
            if let allowLocalhost { args += ["--allow-localhost", allowLocalhost ? "on" : "off"] }
            return args
        case .sandboxStatus: return ["sandbox", "status"]
        case let .sandboxLeases(ws): return ["sandbox", "leases"] + (ws.map { ["--workspace", $0] } ?? [])
        case let .sandboxGrant(ws, scope, target, ttl):
            return ["sandbox", "grant", ws, "--scope-type", scope, "--target", target, "--ttl-minutes", String(ttl)]
        case let .sandboxRevoke(id): return ["sandbox", "revoke", id]
        case let .sandboxRevokeAll(level): return ["sandbox", "revoke-all"] + (level.map { ["--level", $0] } ?? [])
        case let .approvals(pendingOnly): return ["approval", "list", "--heartbeat"] + (pendingOnly ? ["--pending-only"] : [])
        case let .approveTicket(id, mode, ttl):
            return ["approval", "approve", id, "--mode", mode] + (ttl.map { ["--ttl-minutes", String($0)] } ?? [])
        case let .denyTicket(id, lockSession):
            return ["approval", "deny", id] + (lockSession ? [] : ["--no-lock-session"])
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
