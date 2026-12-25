import Foundation

private func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    if !condition() {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }
}

@main
struct ManagerCoreTests {
    static func main() throws {
        // 1. CommandLineSplitter
        let s1 = try CommandLineSplitter.split("python3 -m unittest discover -s tests")
        expect(s1 == ["python3", "-m", "unittest", "discover", "-s", "tests"], "basic split failed")

        let s2 = try CommandLineSplitter.split("pytest -k \"hello world\" 'path with spaces/a.py'")
        expect(s2 == ["pytest", "-k", "hello world", "path with spaces/a.py"], "quoted split failed")

        let s3 = try CommandLineSplitter.split("node scripts/run\\ me.js")
        expect(s3 == ["node", "scripts/run me.js"], "escape split failed")

        let s4 = try CommandLineSplitter.split("pytest -k \"\\d+\"")
        expect(s4 == ["pytest", "-k", "\\d+"], "POSIX double-quote backslash preserved")

        do {
            _ = try CommandLineSplitter.split("pytest \"unclosed")
            expect(false, "expected unclosedQuote error")
        } catch CommandLineSplitError.unclosedQuote {}

        do {
            _ = try CommandLineSplitter.split("   ")
            expect(false, "expected emptyCommand error")
        } catch CommandLineSplitError.emptyCommand {}

        // 2. ProjectNameSanitizer
        expect(ProjectNameSanitizer.suggest(from: URL(fileURLWithPath: "/tmp/My Coffee App")) == "My_Coffee_App", "space sanitize")
        expect(ProjectNameSanitizer.suggest(from: URL(fileURLWithPath: "/tmp/我的项目")) == "local_project", "chinese fallback")
        expect(ProjectNameSanitizer.suggest(from: URL(fileURLWithPath: "/tmp/demo-app_2026")) == "demo-app_2026", "keep valid slug")
        expect(ProjectNameSanitizer.isValid("studio_demo"), "valid project name")
        expect(!ProjectNameSanitizer.isValid("bad name!"), "invalid project name rejected")
        expect(!ProjectNameSanitizer.isValid("-demo"), "leading dash project name rejected")
        expect(!ProjectNameSanitizer.isValid("_demo"), "leading underscore project name rejected")
        expect(ProjectNameSanitizer.isValidTaskID("test-unit_1"), "valid task id")
        expect(!ProjectNameSanitizer.isValidTaskID("BadID"), "uppercase task id rejected")
        expect(!ProjectNameSanitizer.isValidTaskID("-test"), "leading dash task id rejected")
        expect(!ProjectNameSanitizer.isValidTaskID("_test"), "leading underscore task id rejected")

        // 3. BridgePrefixDiscovery version sorting
        expect(BridgePrefixDiscovery.compareVersions("0.7.0", "0.6.1") == .orderedDescending, "0.7.0 > 0.6.1")
        expect(BridgePrefixDiscovery.compareVersions("0.6.1", "0.6.0") == .orderedDescending, "0.6.1 > 0.6.0")
        expect(BridgePrefixDiscovery.compareVersions("0.5.0", "0.7.0") == .orderedAscending, "0.5.0 < 0.7.0")

        // 4. JSON Decoding of Bridge v0.7.0 contracts
        let doctorJSON = #"{"profile":"local-v0.7.0-personal-edit","local_version":"0.7.0","backend":"0.2.2","mcp":"1.0","enabled":true,"projects":1,"tasks":2,"ready":true,"lifecycle":"connection_bound","editable_projects":["studio"],"read_only_projects":[]}"#
        let doc = try JSONDecoder().decode(DoctorReport.self, from: Data(doctorJSON.utf8))
        expect(doc.localVersion == "0.7.0" && doc.ready && doc.tasks == 2, "doctor decode")

        let projJSON = #"{"default":"studio","projects":{"studio":{"mode":"editable","editable":true,"path":"/tmp/studio","generation":"abcd","tasks_total":2,"tasks_enabled":1}}}"#
        let proj = try JSONDecoder().decode(ProjectsDetailResponse.self, from: Data(projJSON.utf8))
        expect(proj.defaultProject == "studio" && proj.projects["studio"]?.tasksEnabled == 1, "projects detail decode")

        let diagJSON = #"{"project":"studio","categories_checked":["syntax"],"files_checked":4,"summary":{"errors":1,"warnings":0,"info":0,"total":1},"verification_boundary":{"scope":"static_analysis_and_config_diagnostics","static_check_status":"failed","runtime_verified":false,"functional_tests_verified":false,"note":"static only"},"findings":[{"category":"syntax","severity":"error","code":"syntax_error","path":"a.yaml","line":2,"detail":"tab_indentation"}],"findings_truncated":false,"test_reports":[]}"#
        let diag = try JSONDecoder().decode(DiagnoseReport.self, from: Data(diagJSON.utf8))
        expect(diag.summary.errors == 1 && !diag.verificationBoundary.runtimeVerified, "diagnose decode")

        let scanJSON = #"{"status":"ok","project":"studio","detected_stacks":["Python"],"recommended":[{"id":"test","title":"运行测试","description":"unittest","tier":"check","risk_level":"LOW","command_summary":"python3 -m unittest","argv":["python3","-m","unittest"]}],"skipped":[]}"#
        let scan = try JSONDecoder().decode(TaskScanResponse.self, from: Data(scanJSON.utf8))
        expect(scan.recommended?.first?.id == "test", "scan decode")

        let logsJSON = #"{"status":"ok","lines":["line 1","line 2"]}"#
        let logs = try JSONDecoder().decode(LogsResponse.self, from: Data(logsJSON.utf8))
        expect(logs.lines.count == 2, "logs decode")

        // 5. v0.8.0 / v0.8.1 version sorting and ToolchainReport decode
        expect(BridgePrefixDiscovery.compareVersions("0.8.1", "0.8.0") == .orderedDescending, "0.8.1 > 0.8.0")
        expect(BridgePrefixDiscovery.compareVersions("0.8.0", "0.7.0") == .orderedDescending, "0.8.0 > 0.7.0")
        let tcJSON = #"{"status":"ok","project":"demo","editable":true,"discovered_bin_dirs":["~/.nvm/versions/node/v24.18.0/bin","/opt/homebrew/bin"],"runtimes":[{"name":"node","available":true,"version":"v24.18.0","path":"~/.nvm/versions/node/v24.18.0/bin/node","source":"version_manager"}],"detected_stacks":["Node/JS/TS"],"package_manager":{"detected":"npm","lockfiles":["package-lock.json"]}}"#
        let tc = try JSONDecoder().decode(ToolchainReport.self, from: Data(tcJSON.utf8))
        expect(tc.runtimes.first?.name == "node" && tc.runtimes.first?.source == "version_manager", "toolchain decode")
        expect(tc.packageManager?.detected == "npm", "toolchain package manager decode")

        let scan081JSON = #"{"status":"ok","project":"demo","detected_stacks":["Node/JS/TS"],"recommended":[{"id":"test_live","title":"运行脚本 test:live","description":"live test","tier":"task","risk_level":"MEDIUM","command_summary":"npm run test:live","argv":["npm","run","test:live"],"default_enabled":false}],"skipped":[],"added":["test_unit","test_live"],"added_enabled":["test_unit"],"added_disabled":["test_live"]}"#
        let scan081 = try JSONDecoder().decode(TaskScanResponse.self, from: Data(scan081JSON.utf8))
        expect(scan081.recommended?.first?.defaultEnabled == false, "scan default_enabled decode")
        expect(scan081.addedEnabled == ["test_unit"] && scan081.addedDisabled == ["test_live"], "scan added_enabled/disabled decode")

        print("ManagerCoreTests: ALL PASSED")
    }
}
