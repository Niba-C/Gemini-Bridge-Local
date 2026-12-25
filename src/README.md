# Gemini Bridge Local v0.8.1

Gemini Bridge Local v0.8.1 is a focused maintenance release on top of v0.8.0's **Safe Local Toolchain & Test Verification Gateway** (**20 fixed-schema MCP tools**), refining auto-scan defaults for heavy/external `package.json` scripts (`live`, `soak`, `e2e`, `stress`, etc.) and fixing zero-execution static version lookup for aliased `node_modules/.bin/*` tools (`tsc` → `typescript`, `biome` → `@biomejs/biome`, `playwright` → `@playwright/test`).

See [docs/RELEASE-0.8.1.md](docs/RELEASE-0.8.1.md) for full details.

## Install into an Isolated Directory

```sh
shasum -a 256 -c SHA256SUMS
python3 -IB scripts/install-local.py --prefix ~/.local/share/gemini-bridge-local-v0.8.1
```

Requires `uv` and Python 3.12 (macOS arm64). Existing earlier bridge prefixes (`0.1.1` through `0.8.0`) are never overwritten or migrated.

## Owner CLI Examples

```sh
B="$HOME/.local/share/gemini-bridge-local-v0.8.1/bridge"
"$B" toolchain --json
"$B" toolchain myproj --json
"$B" task scan myproj --apply
```

## Tools Exposed (20 Fixed-Schema Tools)
- Inspection, Diagnostics, Toolchain & Git: `workspace_status`, `inspect_toolchain`, `project_overview`, `list_project_files`, `search_code`, `search_many`, `search_project_files`, `read_files`, `read_project_file`, `read_project_image`, `code_outline`, `check_project_syntax`, `diagnose_project`, `git_read`
- Safe Multi-File Editing: `prepare_project_changes`, `apply_project_change`, `inspect_project_changes`
- Allowlisted Commands: `list_project_tasks`, `run_project_check`, `run_project_task`
