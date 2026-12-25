import Darwin
import Foundation

public struct CLIOutput: Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
}

public enum BridgeCLIError: Error, LocalizedError {
    case launchFailed(String)
    case timedOut
    case decodeFailed(String)
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .launchFailed(let msg): return "无法启动 Bridge 命令：\(msg)"
        case .timedOut: return "Bridge 命令执行超时，请稍后重试。"
        case .decodeFailed(let msg): return "解析 Bridge 返回数据失败：\(msg)"
        case .commandFailed(let msg): return msg
        }
    }
}

private final class BoundedBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private var data = Data()

    init(limit: Int) { self.limit = limit }

    func append(_ chunk: Data) {
        lock.lock()
        defer { lock.unlock() }
        guard data.count < limit else { return }
        let room = limit - data.count
        data.append(chunk.prefix(room))
    }

    func value() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}

/// Safe, shell-free subprocess client for the owner-only `bridge` CLI.
public struct BridgeCLI: Sendable {
    public let bridgeURL: URL
    private let maxOutputBytes = 2 * 1024 * 1024

    public init(bridgeURL: URL) {
        self.bridgeURL = bridgeURL
    }

    public func run(_ arguments: [String], timeoutSeconds: Double = 15.0) async throws -> CLIOutput {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = self.bridgeURL
                proc.arguments = arguments
                proc.standardInput = FileHandle.nullDevice

                var env: [String: String] = [
                    "PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                    "LC_ALL": "C.UTF-8",
                    "LANG": "C.UTF-8",
                ]
                if let home = ProcessInfo.processInfo.environment["HOME"] {
                    env["HOME"] = home
                }
                proc.environment = env

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                let outBuf = BoundedBuffer(limit: self.maxOutputBytes)
                let errBuf = BoundedBuffer(limit: self.maxOutputBytes)
                let drainGroup = DispatchGroup()

                let done = DispatchSemaphore(value: 0)
                proc.terminationHandler = { _ in done.signal() }

                do {
                    try proc.run()
                } catch {
                    try? outPipe.fileHandleForReading.close()
                    try? errPipe.fileHandleForReading.close()
                    continuation.resume(throwing: BridgeCLIError.launchFailed(error.localizedDescription))
                    return
                }

                drainGroup.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer {
                        try? outPipe.fileHandleForReading.close()
                        drainGroup.leave()
                    }
                    let handle = outPipe.fileHandleForReading
                    while let chunk = try? handle.read(upToCount: 65536), !chunk.isEmpty {
                        outBuf.append(chunk)
                    }
                }

                drainGroup.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer {
                        try? errPipe.fileHandleForReading.close()
                        drainGroup.leave()
                    }
                    let handle = errPipe.fileHandleForReading
                    while let chunk = try? handle.read(upToCount: 65536), !chunk.isEmpty {
                        errBuf.append(chunk)
                    }
                }

                var timedOut = false
                if done.wait(timeout: .now() + timeoutSeconds) == .timedOut {
                    timedOut = true
                    if proc.isRunning { proc.terminate() }
                    if done.wait(timeout: .now() + 2.0) == .timedOut && proc.isRunning {
                        kill(proc.processIdentifier, SIGKILL)
                        _ = done.wait(timeout: .now() + 2.0)
                    }
                    try? outPipe.fileHandleForReading.close()
                    try? errPipe.fileHandleForReading.close()
                }

                _ = drainGroup.wait(timeout: .now() + 2.0)
                let outStr = String(decoding: outBuf.value(), as: UTF8.self)
                let errStr = String(decoding: errBuf.value(), as: UTF8.self)
                continuation.resume(returning: CLIOutput(
                    exitCode: timedOut ? -1 : proc.terminationStatus,
                    stdout: outStr,
                    stderr: errStr,
                    timedOut: timedOut
                ))
            }
        }
    }

    private func decodeJSON<T: Decodable>(_ type: T.Type, from output: CLIOutput) throws -> T {
        if output.timedOut { throw BridgeCLIError.timedOut }
        let trimmed = output.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8), !trimmed.isEmpty else {
            let err = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw BridgeCLIError.commandFailed(err.isEmpty ? "Bridge 未返回有效结果。" : err)
        }
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw BridgeCLIError.decodeFailed(error.localizedDescription)
        }
    }

    // MARK: - Typed Operations

    public func doctor() async throws -> DoctorReport {
        let out = try await run(["doctor"])
        return try decodeJSON(DoctorReport.self, from: out)
    }

    public func commandPath() async throws -> String? {
        let out = try await run(["command"])
        guard out.exitCode == 0 else { return nil }
        let text = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    public func setEnabled(_ enabled: Bool) async throws {
        let out = try await run([enabled ? "enable" : "disable"])
        if out.timedOut { throw BridgeCLIError.timedOut }
        if out.exitCode != 0 {
            let msg = out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw BridgeCLIError.commandFailed(msg.isEmpty ? "切换连接器状态失败。" : msg)
        }
    }

    public func projectsDetail() async throws -> ProjectsDetailResponse {
        let out = try await run(["projects", "--detail"])
        return try decodeJSON(ProjectsDetailResponse.self, from: out)
    }

    public func addProject(
        path: String,
        name: String,
        editable: Bool,
        makeDefault: Bool,
        scanTasks: Bool
    ) async throws {
        var args = ["add", path, "--name=\(name)", editable ? "--edit" : "--read-only"]
        if makeDefault { args.append("--default") }
        if scanTasks { args.append("--scan-tasks") }
        let out = try await run(args, timeoutSeconds: 25)
        if out.timedOut { throw BridgeCLIError.timedOut }
        if out.exitCode != 0 {
            let msg = out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw BridgeCLIError.commandFailed(msg.isEmpty ? "添加项目失败，请检查项目路径和名称。" : msg)
        }
    }

    public func removeProject(name: String) async throws {
        let out = try await run(["remove", name])
        if out.timedOut { throw BridgeCLIError.timedOut }
        if out.exitCode != 0 {
            let msg = out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw BridgeCLIError.commandFailed(msg.isEmpty ? "移除项目失败。" : msg)
        }
    }

    public func setDefaultProject(name: String) async throws -> ProjectMutationResponse {
        let out = try await run(["project", "default", name, "--json"])
        return try decodeJSON(ProjectMutationResponse.self, from: out)
    }

    public func setProjectEditable(name: String, editable: Bool) async throws -> ProjectMutationResponse {
        let flag = editable ? "--editable" : "--read-only"
        let out = try await run(["project", "mode", name, flag, "--json"])
        return try decodeJSON(ProjectMutationResponse.self, from: out)
    }

    public func taskList(project: String? = nil) async throws -> TaskListResponse {
        var args = ["task", "list", "--json"]
        if let project { args.append("--project=\(project)") }
        let out = try await run(args)
        return try decodeJSON(TaskListResponse.self, from: out)
    }

    public func taskScan(project: String, apply: Bool, checksOnly: Bool = false) async throws -> TaskScanResponse {
        var args = ["task", "scan", project, "--json"]
        if apply { args.append("--apply") }
        if checksOnly { args.append("--checks-only") }
        let out = try await run(args, timeoutSeconds: 20)
        return try decodeJSON(TaskScanResponse.self, from: out)
    }

    public func taskAdd(
        project: String,
        taskID: String,
        argv: [String],
        tier: String = "auto",
        title: String? = nil,
        description: String? = nil,
        allowTarget: String? = nil,
        timeout: Int = 120,
        assumeYes: Bool = false,
        replace: Bool = false
    ) async throws -> TaskMutationResponse {
        var args = ["task", "add", project, taskID, "--json", "--tier=\(tier)", "--timeout=\(timeout)"]
        if let title, !title.isEmpty { args.append("--title=\(title)") }
        if let description, !description.isEmpty { args.append("--desc=\(description)") }
        if let allowTarget, !allowTarget.isEmpty, allowTarget != "none" { args.append("--allow-target=\(allowTarget)") }
        if assumeYes { args.append("--yes") }
        if replace { args.append("--replace") }
        args.append("--")
        args.append(contentsOf: argv)
        let out = try await run(args, timeoutSeconds: 20)
        return try decodeJSON(TaskMutationResponse.self, from: out)
    }

    public func taskSetEnabled(project: String, taskID: String, enabled: Bool) async throws -> TaskMutationResponse {
        let verb = enabled ? "enable" : "disable"
        let out = try await run(["task", verb, project, taskID, "--json"])
        return try decodeJSON(TaskMutationResponse.self, from: out)
    }

    public func taskRemove(project: String, taskID: String) async throws -> TaskMutationResponse {
        let out = try await run(["task", "remove", project, taskID, "--json"])
        return try decodeJSON(TaskMutationResponse.self, from: out)
    }

    public func diagnose(project: String, categories: [String] = []) async throws -> DiagnoseReport {
        var args = ["diagnose", project, "--max-findings=100", "--json"]
        if !categories.isEmpty {
            args.append("--categories")
            args.append(contentsOf: categories)
        }
        let out = try await run(args, timeoutSeconds: 25)
        if out.timedOut { throw BridgeCLIError.timedOut }
        let trimmed = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if let data = trimmed.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ok = obj["ok"] as? Bool, ok == false {
            let errCode = obj["error"] as? String ?? "workspace_unavailable"
            throw BridgeCLIError.commandFailed("静态体检无法完成（\(errCode)），请确认连接器已开启且项目目录可访问。")
        }
        return try decodeJSON(DiagnoseReport.self, from: out)
    }

    public func changesList(project: String) async throws -> HistoryListResponse {
        let out = try await run(["changes", "list", "--project", project])
        return try decodeJSON(HistoryListResponse.self, from: out)
    }

    public func changesShow(project: String, planID: String) async throws -> HistoryShowResponse {
        let out = try await run(["changes", "show", planID, "--project", project])
        return try decodeJSON(HistoryShowResponse.self, from: out)
    }

    public func restorePreview(project: String, planID: String, index: Int) async throws -> RestorePreviewResponse {
        let out = try await run(["restore", "preview", planID, String(index), "--project", project])
        return try decodeJSON(RestorePreviewResponse.self, from: out)
    }

    public func changesPrune(project: String, force: Bool = false) async throws -> HistoryListResponse {
        var args = ["changes", "prune", "--project", project]
        if force { args.append("--force") }
        let out = try await run(args)
        return try decodeJSON(HistoryListResponse.self, from: out)
    }

    public func toolchain(project: String? = nil) async throws -> ToolchainReport {
        var args = ["toolchain"]
        if let project {
            guard ProjectNameSanitizer.isValid(project) else {
                throw BridgeCLIError.commandFailed("项目名不合法：\(project)")
            }
            args.append(project)
        }
        args.append("--json")
        let out = try await run(args, timeoutSeconds: 20)
        return try decodeJSON(ToolchainReport.self, from: out)
    }

    public func logs(tail: Int = 100) async throws -> LogsResponse {
        let out = try await run(["logs", "--tail", String(tail), "--json"])
        return try decodeJSON(LogsResponse.self, from: out)
    }
}
