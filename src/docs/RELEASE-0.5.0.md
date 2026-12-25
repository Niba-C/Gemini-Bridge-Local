# Gemini Bridge Local 0.5.0 — Personal Edit Mode

## What's New in 0.5.0

- **Personal Edit Mode (`--edit`)**: Register any trusted local project directory for long-lived read + multi-file editing via Gemini Mac native stdio MCP, with instant local `disable` / `enable` / `remove`.
- **Unified Tool Catalog**: Combines all v0.4 read/search/navigation/Python AST outline/static syntax/read-only Git tools with three fixed-schema editing tools (`prepare_project_changes`, `apply_project_change`, `inspect_project_changes`). Legacy unreviewed write bypasses are hidden in Personal Edit Mode.
- **Visible Diff Binding**: Every `apply_project_change` requires the exact `display_text` produced by `prepare_project_changes`, so Gemini's native approval card displays the actual changes before writing.
- **macOS APFS Native Safety & Everyday Usability**: Uses `fclonefileat(CLONE_ACL)` + private staging + `renameatx_np(RENAME_SWAP | RENAME_NOFOLLOW_ANY)` for patches and `RENAME_EXCL | RENAME_NOFOLLOW_ANY` for exclusive `mkdir`/`create`, with per-object `com.apple.provenance` stability checks, original file backups, HMAC-authenticated SQLite timeline, and independent post-write readback. In Personal Edit Mode, preserves executable scripts (`0755`) and group-writable files (`0664`), tolerates harmless macOS editor xattrs while still blocking `com.apple.quarantine` and ACLs, allows safe developer dotfiles (`.gitignore`, `.editorconfig`, `.github/**`, `.vscode/**`) while blocking `.env`/`.ssh`/`.git`/`AGENTS.md`/`CLAUDE.md`, supports multi-level nested `mkdir` in one plan, and creates new files/dirs with standard `0644`/`0755` permissions.
- **Multi-Plan Flow & History CLI**: Supports multiple projects (mix editable & read-only), automatic archiving of prior unfinished non-unknown plans when starting a new plan, cross-session read-only inspection (`inspect_project_changes`), and local CLI `bridge changes list/show/close/prune` + read-only `bridge restore preview`.
- **Single-Pass `search_many` Optimization**: Uses dirfd-pinned single-pass traversal, precompiled sensitive-path matching, and combined literal pre-filtering to reduce `open()` syscalls by ~98% while preserving full TOCTOU, symlink, `st_nlink`, and `.gitignore` invariants.

## Quick Start (macOS arm64)

```bash
# 1. Install to ~/.local/share/gemini-bridge-local-v0.5.0
python3.12 scripts/install-local.py

# 2. Register a project in Personal Edit Mode (and optionally read-only projects)
~/.local/share/gemini-bridge-local-v0.5.0/bridge add /path/to/your/project --name myproj --edit --default

# 3. Enable the connector & print the Gemini Mac MCP command
~/.local/share/gemini-bridge-local-v0.5.0/bridge enable
~/.local/share/gemini-bridge-local-v0.5.0/bridge command
```

In Gemini Mac, add a local stdio MCP connector with the printed command, keep full file access & network **OFF**, and set `prepare_project_changes` and `apply_project_change` to **Always ask**.

## Known Limitations

- **No arbitrary Shell / project code execution** (frozen pending official macOS approval handoff).
- **No cross-connection background jobs** (`managed_job` remains disabled under default narrow sandbox).
- **No MCP image input to Gemini** (attach images manually in Gemini Mac).
- **Read-only restore preview only (`U0`)**: Automated file rollback writes remain disabled; use `bridge restore preview` or Git to revert changes.
- **Gemini Mac `-9` process exit**: Gemini Mac routinely terminates idle stdio MCP child processes with `SIGKILL (-9)` after receiving tool replies. All file locks are kernel-released on exit and all write states are durably persisted.
