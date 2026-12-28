import Foundation

@main
struct ManagerCoreTests {
    static func main() throws {
        var checks = 0
        func check(_ condition: Bool, _ reason: String = #function, line: Int = #line) {
            guard condition else { fatalError("Failed at \(line) — \(reason)") }
            checks += 1
        }
        func parse<T: Decodable>(_ type: T.Type, _ string: String) throws -> T {
            try BridgeJSON.decode(type, Data(string.utf8))
        }
        let local = try parse(DoctorReport.self, """
            {"version":"1.1.0","enabled":true,"ready":true,"workspace_count":2,"paused":false,
             "daemon":{"alive":true,"transport_available":"file_queue","pid":999,"active_jobs":3},
             "modules":{"core":true,"dcc_3d":true},"active_sessions":3,
             "snapshot_quota":{"records":2,"max_records":200,"blob_bytes":10,"max_blob_bytes":524288000}}
            """)
        check(local.enabled && local.ready)
        check(local.displayVersion == "1.1.0")
        check(local.workspaceTotal == 2)
        check(local.activeSessions == 3)
        check(local.daemon?.alive == true)
        check(local.daemon?.transportAvailable == "file_queue")
        check(local.daemon?.pid == 999)
        check(local.modules?.core == true)
        check(local.modules?.dcc3D == true)
        check(local.snapshotQuota?.records == 2)
        check(local.snapshotQuota?.maxBlobBytes == 524288000)
        check(local.snapshotQuota?.usedBytes == 10)
        let quota = try parse(SnapshotQuota.self, """
            {"records":2,"max_records":200,"blob_bytes":10,"trash_bytes":42,"total_bytes":52,"max_blob_bytes":524288000}
            """)
        check(quota.usedBytes == 52 && quota.trashBytes == 42)
        for old in ["0.9.0", "0.8.1"] {
            let legacy = try parse(DoctorReport.self, """
                {"local_version":"\(old)","enabled":true,"ready":true,"projects":3,"dcc_sessions":[]}
                """)
            check(legacy.displayVersion == old)
            check(legacy.workspaceTotal == 3)
            check(legacy.modules == nil && legacy.paused == nil)
        }
        let workspace = try parse(WorkspaceList.self, """
            {"default":"demo","workspaces":[{"name":"demo","access":"workspace","root":"/tmp/synthetic",
              "is_default":true,"available":true,"engine":{"kind":"multi","details":{"blender":false,
              "python":true,"unreal":[{"path":"nested/probe.uproject"}]}}}]}
            """)
        check(workspace.default == "demo")
        check(workspace.workspaces.first?.isDefault == true)
        check(workspace.workspaces.first?.engine?.names == ["Python", "Unreal"])
        check(workspace.workspaces.first?.access == .workspace)
        check(WorkspaceAccess.readOnly.rawValue == "read_only")
        check(WorkspaceAccess.allCases.count == 3)
        check(try parse(PauseState.self, #"{"paused":true}"#).paused)
        let modules = try parse(ModuleReport.self, #"{"modules":{"core":true,"dcc_3d":false},"reconnect":true}"#)
        check(!modules.modules.dcc3D)
        check(modules.reconnect == true)
        let snapshot = try parse(SnapshotSummary.self, """
            {"tool":"write_file","created_at":12345,"snapshot_id":"a","workspace":"demo","summary":"write",
             "paths":["a.txt"],"total_blob_bytes":14,"undoable":true,"rollback_of":null}
            """)
        check(snapshot.id == "a")
        check(snapshot.paths == ["a.txt"])
        check(snapshot.undoable && snapshot.rollbackOf == nil)
        let detail = try parse(SnapshotDetail.self, """
            {"snapshot_id":"a","entries":[{"action":"modified","path":"/tmp/a","rel_path":"a",
            "before_size":4,"after_size":10,"before_sha256":"abc","after_sha256":"def"}]}
            """)
        check(detail.entries.first?.title == "修改")
        check(detail.entries.first?.beforeSha256 == "abc")
        check(detail.entries.first?.afterSize == 10)
        let session = try parse(AgentSessionSummary.self, """
            {"session_id":"s","status":"running","workspace":"demo","command_preview":"echo hi","pid":999,
            "duration_seconds":2.5,"started_at":111,"pty":true,"is_daemon":true}
            """)
        check(session.id == "s" && session.live)
        check(session.pty && session.isDaemon)
        check(session.durationSeconds == 2.5)
        let editor = try parse(EditorSessions.self, #"{"sessions":[{"session_id":"b","workspace":"demo","dcc":"blender","pid":12}]}"#)
        check(editor.sessions.first?.workspace == "demo")
        let snippet = try parse(ClientConfigSnippet.self, """
            {"gemini":"/tmp/local/gemini","claude_desktop":{"mcpServers":{"test":{"command":"/tmp/local/gemini","args":[]}}}}
            """)
        check(snippet.gemini == "/tmp/local/gemini")
        check(snippet.claudeDesktop.mcpServers["test"]?.args.isEmpty == true)
        check(snippet.claudeJSON.contains("mcpServers"))
        let conflict = try parse(CLIProblem.self, #"{"error":"rollback_conflict","conflicts":["a"]}"#)
        check(conflict.conflicts == ["a"])
        check(OwnerCommand.rollback("a", true).arguments == ["snapshot", "rollback", "a", "--force"])
        check(OwnerCommand.add("/tmp/a b", nil, .readOnly, false).arguments[2] == "/tmp/a b")
        check(OwnerCommand.plugin("a", "unreal", true).arguments.contains("--workspace"))
        check(OwnerCommand.dccModule(false).arguments == ["module", "disable", "dcc_3d"])
        check(BridgePrefixDiscovery.compareVersions("1.1.0","0.9.0") == .orderedDescending)
        check(BridgePrefixDiscovery.compareVersions("0.10.0","0.9.0") == .orderedDescending)
        check(BridgePrefixDiscovery.compareVersions("0.9.0","0.8.1") == .orderedDescending)
        check(BridgePrefixDiscovery.compareVersions("1.1.0","1.0.0") == .orderedDescending)
        check(BridgePrefixDiscovery.compareVersions("1.0.0","0.9.0") == .orderedDescending)
        let ttl = try parse(WorkspaceEntry.self, """
            {"name":"notes","root":"/tmp/docs","access":"read_write","label":"开发笔记","expires_at":1000,"revert_access":"read_only"}
            """)
        check(ttl.expiresAt == 1000 && ttl.revertAccess == .readOnly)
        check(ttl.access == .readWrite && ttl.title == "开发笔记")
        let events = try parse(ActivityReport.self, """
            {"client_activity":{"last_seen_at":22,"last_tool":"list_dir","recent_count":1},
             "activity":[{"time":22,"client_session_id":"session","tool":"list_dir","ok":false,
             "target":"sample","elapsed_ms":2.5,"error":"workspace_required"}]}
            """)
        check(events.clientActivity.lastTool == "list_dir")
        check(events.activity.first?.elapsedMs == 2.5 && events.activity.first?.ok == false)
        let network = try parse(NetworkReport.self, #"{"keys":["NO_PROXY"],"values":{"NO_PROXY":"localhost"}}"#)
        check(network.keys == ["NO_PROXY"] && network.values["NO_PROXY"] == "localhost")
        let file = try parse(SnapshotDiff.self, #"{"entries":[{"rel_path":"a","kind":"text","diff":"+a","truncated":false}]}"#)
        check(file.entries.first?.diff == "+a")
        let plugin = try parse(Companion.self, """
            {"installed":true,"installed_version":"1.0.0","needs_upgrade":true,"current_version":"1.1.0",
            "user_script_conflict":false,"online_sessions":[],"path":"/tmp/script"}
            """)
        check(plugin.badge == "待升级 v1.0.0")
        check(OwnerCommand.temporary("example",.workspace,30,.readWrite).arguments.suffix(2) == ["--revert-access","read_write"])
        check(OwnerCommand.networkSet(["HTTP_PROXY":"private"]).arguments == ["network-env","set","--stdin-json"])
        check(OwnerCommand.single("a","test",true).arguments.contains("--path=test"))
        let mixed = try parse(SnapshotSummary.self, """
            {"tool":"apply_patch","created_at":123,"snapshot_id":"s","workspace":"demo","workspaces":["demo","extra"],
            "summary":"write","total_blob_bytes":3,"paths":["shared","shared"],"undoable":true}
            """)
        check(mixed.scope.count == 2 && mixed.scopeText == "demo、extra")
        let move = try parse(SnapshotDetail.Entry.self, """
            {"action":"moved","path":"/tmp/a","rel_path":"shared","workspace":"extra",
             "source_workspace":"demo","before_size":10,"after_size":10}
            """)
        check(move.displayPath == "demo → extra / shared")
        check(snapshot.scopeText == "demo")
        let fm = FileManager.default
        let home = fm.temporaryDirectory.appendingPathComponent("gb110-fixture-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: home) }
        for version in ["0.8.1","1.1.0","1.0.0","0.9.0","0.7.0"] {
            let root = home.appendingPathComponent(".local/share/gemini-bridge-local-v\(version)")
            try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            for leaf in ["bridge","gemini",".local-rc"] {
                let file = root.appendingPathComponent(leaf)
                try Data("gemini-bridge-local/\(version)/1\n".utf8).write(to: file)
                try fm.setAttributes([.posixPermissions: leaf == ".local-rc" ? 0o600 : 0o700], ofItemAtPath: file.path)
            }
        }
        let found = BridgePrefixDiscovery.discover(homeDirectory: home)
        check(found.map(\.version) == ["1.1.0", "1.0.0", "0.9.0", "0.8.1"])
        check(found.filter(\.isCurrent).count == 1)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: found[0].bridgeURL.path)
        check(BridgePrefixDiscovery.discover(homeDirectory: home).count == 3)
        print("ManagerCoreTests ALL PASSED (\(checks) checks)")
    }
}
