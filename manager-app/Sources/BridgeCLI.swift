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
    case drift([String])
    case timedOut
    case decodeFailed(String)
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .launchFailed(let msg): return "无法启动 Bridge 命令：\(msg)"
        case .drift: return "磁盘内容已改变，回滚已停止。"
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
    private let bridgeURL: URL
    private let maxOutputBytes = 12 * 1024 * 1024

    public init(bridgeURL: URL) {
        self.bridgeURL = bridgeURL
    }

    private func run(_ arguments: [String], input: Data?, timeoutSeconds: Double = 15.0) async throws -> CLIOutput {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = self.bridgeURL
                proc.arguments = arguments
                let inputPipe: Pipe? = input != nil ? Pipe() : nil
                if let inputPipe { proc.standardInput = inputPipe }
                else { proc.standardInput = FileHandle.nullDevice }

                var env: [String: String] = [
                    "PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                    "LC_ALL": "C.UTF-8",
                    "LANG": "C.UTF-8",
                ]
                if let home = ProcessInfo.processInfo.environment["HOME"] {
                    env["HOME"] = home
                }
                if let tmp = ProcessInfo.processInfo.environment["TMPDIR"] { env["TMPDIR"] = tmp }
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
                    if let input, let inputPipe {
                        DispatchQueue.global(qos: .utility).async {
                            try? inputPipe.fileHandleForWriting.write(contentsOf: input)
                            try? inputPipe.fileHandleForWriting.close()
                        }
                    }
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

    func data(_ command: OwnerCommand) async throws -> Data {
        let output = try await run(["--json"] + command.arguments, input: command.stdin, timeoutSeconds: 45)
        if output.timedOut { throw BridgeCLIError.timedOut }
        let raw = Data(output.stdout.utf8)
        guard output.exitCode == 0 else {
            let problem = try? BridgeJSON.decode(CLIProblem.self, raw)
            if problem?.error == "rollback_conflict" {
                throw BridgeCLIError.drift(problem?.conflicts ?? [])
            }
            let explanations = [
                "workspace_exec_disabled": "该工作区未授权执行命令。",
                "snapshot_window_changed": "已出现新快照，请刷新后重新核对回滚范围。",
                "snapshot_metadata_only": "选中的记录中存在无法回滚的快照。",
                "invalid_label": "显示名称最多 128 个字符，不可包含控制字符。",
                "invalid_network_env": "请检查代理键名与输入内容。",
                "workspace_root_exists": "这个目录已登记。",
                "workspace_exists": "工作区名称已被使用。",
                "workspace_read_only": "此工作区是只读的。",
                "bridge_paused": "请先恢复 Bridge，再修改文件。",
                "daemon_offline": "请先启动 Daemon。",
                "sensitive_path_blocked": "所选路径包含受保护的文件。",
                "workspace_root_changed": "目录已被替换，请重新核对工作区。",
                "install_launch_agent_first": "请先安装 LaunchAgent。",
                "existing_user_script": "同名脚本已存在，未覆盖用户文件。",
                "sandbox_unavailable": "Seatbelt 沙箱不可用，已拒绝执行。",
                "invalid_l3_ttl": "L3 免沙箱破窗租约最长 15 分钟。",
                "ro_workspace_escalation_denied": "只读工作区不允许提权。",
                "approval_payload_mismatch": "命令参数与审批票据不匹配，已拒绝执行。",
                "approval_ticket_consumed": "该审批票据已被使用。",
                "approval_ticket_expired": "该审批票据已过期。",
                "elevation_denied": "用户已拒绝该提权请求。",
                "unsafe_fs_write_target": "目标目录受保护，不允许授予外部写入。",
                "invalid_net_domain": "域名格式不合法或过于宽泛。",
                "git_unsafe_config": "仓库包含高危 Git 配置，已拒绝读取。",
                "git_filter_disabled": "仓库包含高危 Git 过滤器或 Hook 配置，已拒绝读取。",
                "module_disabled": "该扩展模块尚未启用。",
                "manager_offline_fail_closed": "Manager 离线，已按 Fail-Closed 策略拒绝远端写操作。",
                "host_key_mismatch": "远端 SSH 主机指纹不匹配（可能存在中间人攻击），已立即断开。",
                "remote_host_locked": "该远端主机已锁定，请先核查审计日志后解锁。",
                "remote_ip_outside_cidr": "远端主机解析到的 IP 不在允许的 CIDR 网段内。",
                "remote_path_blocked": "远端路径不合法或包含穿越/保留名，已拦截。",
                "remote_symlink_blocked": "远端目标为符号链接或 Junction，已拦截。",
                "remote_extension_blocked": "远端文件后缀不在允许白名单内。",
                "remote_http_route_denied": "远端 HTTP 路径不在放行白名单内或命中高危拒放前缀。",
                "remote_http_redirect_blocked": "远端 HTTP 返回 3xx 重定向，已按安全策略阻断。",
                "comfyui_workflow_blocked": "ComfyUI 工作流包含高危节点或越界路径，已拦截。",
                "remote_quota_exceeded": "已超过该主机的 10 分钟传输流量配额。",
                "remote_rate_limited": "已触发该远端操作的速率限制，请稍后重试。",
                "invalid_pairing_code": "配对码格式无效，请完整粘贴 GBL-PAIR-V1:... 字符串。"
            ]
            let key = problem?.error ?? output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw BridgeCLIError.commandFailed(explanations[key] ?? (key.isEmpty ? "操作未完成" : key))
        }
        return raw
    }

    func get<T: Decodable & Sendable>(_ command: OwnerCommand, _ type: T.Type) async throws -> T {
        let raw = try await data(command)
        do {
            return try BridgeJSON.decode(T.self, raw)
        } catch {
            throw BridgeCLIError.decodeFailed(String(describing: error))
        }
    }
}
