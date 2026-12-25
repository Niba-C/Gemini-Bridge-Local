# Gemini Bridge Local v0.7.0 Release Notes

**Release Date**: 2026-12-23  
**Profile**: `local-v0.7.0-personal-edit`  
**Target Platform**: macOS 14.0+ arm64 (Python 3.12 backend + native SwiftUI `Gemini Bridge Manager.app`)

## Why v0.7.0 Skipped the Old Git Workflow Roadmap
Gemini Mac now ships a native `@Git` local integration covering `list repos`, `status`, `log`, `show`, `diff`, branching, staging, committing, stashing, pull, and push. Instead of duplicating `@Git`, v0.7.0 promotes the **Mac Graphical Management Tool** (originally planned for v0.8) so non-engineering users can operate Gemini Bridge visually.

## What's New in v0.7.0

### 1. Native macOS App: `Gemini Bridge Manager.app`
Zero-dependency SwiftUI app (compiled with system `xcrun swiftc`, arm64 macOS 14.0+) providing 5 views:
1. **概览与连接 (Overview)**: Live health banner, metrics, one-click Enable/Disable, connector path copy button, 3-step Gemini Mac setup guide, and multi-version installation switcher.
2. **项目管理 (Projects)**: Native folder picker (`fileImporter`) to register projects with auto-suggested valid slug names, default-star switcher, live Edit/Read-Only toggle with safety confirmation, Reveal in Finder, and safe unregister (never deletes local files).
3. **白名单命令 (Tasks)**: Visual auto-scan recommendations with Chinese descriptions & risk badges (🟢 LOW / 🟡 MEDIUM), one-click enable all or per-item enable, auto-skipped unsafe commands list, live Enable/Disable toggles (hot-reload — no Gemini restart required), and a guided `+ 新增命令` sheet handling medium-risk confirmation (`--yes`) and high-risk blocks.
4. **静态体检 (Diagnostics)**: One-click multi-language static check & config diagnostics (`diagnose`) with category filter chips, explicit verification boundary banner (`静态体检通过 ≠ 程序已运行成功 ≠ 功能测试通过`), severity filter, findings list, and parsed existing test reports.
5. **修改历史与日志 (History & Logs)**: Browse change plans (`changes list`), inspect step details (`changes show`), read-only inverse diff preview (`restore preview`), history pruning (`changes prune`), and sanitized `stdio.log` viewer (`logs --tail`).

### 2. New Owner CLI Commands (100% Backward-Compatible)
- `bridge projects --detail` — returns full path, mode, generation, and task counts per project (plain `bridge projects` unchanged)
- `bridge project default <name> [--json]` — atomically switches default project preserving generation, ledger, and tasks
- `bridge project mode <name> (--editable | --read-only) [--json]` — upgrades or downgrades project edit permission safely (acquires exclusive session lock on downgrade, disables `task`-tier commands, preserves generation)
- `bridge logs [--tail N] [--json]` — safely reads `state/logs/stdio.log` via `O_NOFOLLOW` with host path and secret redaction

### 3. Security Guarantees
- The SwiftUI GUI never modifies `state/` files directly and never executes shell commands (`Foundation.Process` with explicit `executableURL` and `arguments` only, concurrent bounded pipe draining, per-call timeouts).
- All 19 fixed-schema MCP tools, sensitive-file protections, and zero-execution static diagnostic guarantees from v0.6.1 remain intact.
- Strictly isolated from `v0.5.0`, `v0.6.0`, and `v0.6.1` installations.
