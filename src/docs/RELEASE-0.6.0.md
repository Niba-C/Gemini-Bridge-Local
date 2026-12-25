# Gemini Bridge Local v0.6.0 Release Notes

**Release Date**: 2026-12-22  
**Target Platform**: macOS arm64 (Apple Silicon, Python 3.12)  
**Profile**: `local-v0.6.0-personal-edit`

## What's New in v0.6.0

### 1. Owner-Allowlisted Preset Commands (`bridge task`)
Adds safe, non-arbitrary command execution for Personal Edit Mode so Gemini Mac Task Mode can run real project tests, linters, typecheckers, builds, and local scripts — **without** enabling arbitrary shell execution or network package installs.

- **Auto-Scan & One-Click Enable** (`bridge task scan <project> [--apply]` / `bridge add --scan-tasks`):
  - Read-only static inspection of Python (`pyproject.toml`, `pytest.ini`, `tests/`, `.venv/`), Node/JS/TS (`package.json`, `tsconfig.json`), Swift (`Package.swift`), Rust (`Cargo.toml`), Go (`go.mod`), and `Makefile` projects.
  - Automatically skips daemon/watch scripts (`dev`, `start`, `serve`, `watch`, `preview`) and rejects unsafe scripts failing `command_policy`.
  - Produces plain-Chinese explanations so beginners never need to memorize test/lint flags.
- **Built-in Security Risk Gate** (`bridge task add <project> <task_id> -- <cmd...>`):
  - **LOW (`check` tier)**: Read-only verification (`pytest`, `unittest`, `ruff check`, `mypy`, `pyright`, `eslint`, `tsc --noEmit`, `vitest run`, `swift test`, `cargo test/check/clippy`, `go test/vet`, read-only `git`).
  - **MEDIUM (`task` tier)**: Local build, format, or project-relative `.py`/`.js`/`.mjs`/`.cjs`/`.go` script (requires `--yes` or interactive confirmation; disabled on read-only projects).
  - **BLOCKED**: Arbitrary shells (`sh`, `bash`, `zsh`, `osascript`), privilege escalation/destructive tools (`sudo`, `rm`, `chmod`, `kill`), network/remote tools (`curl`, `wget`, `ssh`, `rsync`), package installs/download-exec (`pip install`, `npm install`, `uv sync/add`, `npx`, `uvx`, `brew`), inline code flags (`python3 -c`, `node -e`), and path-escaping scripts.
- **Live Hot-Reload (No Gemini Restart Needed)**:
  - Tasks are stored in private `state/personal-tasks.json` guarded by `state/personal-tasks.lock` (separate from `bridge.lock`).
  - Registering, enabling, disabling, or removing a command takes effect immediately inside an already-running Gemini Mac session.
- **Two-Tier Fixed MCP Tool Surface (18 tools total)**:
  - `list_project_tasks(project?)`: Lists registered tasks, tiers, and ready status.
  - `run_project_check(project, task, target_path?)`: Read-only verification tier.
  - `run_project_task(project, task, target_path?)`: Local build/format/script execution tier.
- **Process & Environment Safety**:
  - Runs with `shell=False`, `start_new_session=True`, clean allowlisted macOS environment (API keys/secrets/DYLD stripped), bounded stdout/stderr draining, relative-path output formatting, secret redaction, per-project concurrency lock, and guaranteed process-group cleanup on timeout or MCP disconnect.
  - Bound to both `installation` ID and project `generation` ID so removed and re-added projects never inherit stale tasks.

## Preserved from v0.5.0
- All 15 v0.5.0 Personal Edit Mode read/search/outline/syntax/git/edit tools, performance optimizations, everyday usability relaxations, and offline `bridge changes` history management remain intact.
- Legacy `edit-trial` and `test-local.py` compatibility remain intact.
