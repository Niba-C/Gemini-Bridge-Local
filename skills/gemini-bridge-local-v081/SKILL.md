---
name: gemini-bridge-local-v081
description: Use GeminiBridgeV081 as a safe local host toolchain & test verification gateway (20 fixed MCP tools). Start with inspect_toolchain to check nvm/node/npm/pnpm/bun/python3/uv/tsc/oxlint versions, then run fast single-file checks via run_project_check(target_path=..., tail_lines=...).
---

# Gemini Bridge Local v0.8.1 Skill

In Gemini Mac with **Connected Folders** and **`@Git`** enabled, use native tools for fast file reads/edits and basic Git commits. Use **`GeminiBridgeV081`** for what the Gemini sandbox cannot access: **host developer toolchains** (`nvm` Node 24, `npm`, `pnpm`, `bun`, `python3`, `uv`, `oxlint`, `tsc`, `swift`, etc.), preset testing/linting, and multi-language static diagnostics.

## Recommended Workflow
1. **Discover environment first**: call `inspect_toolchain(project="...")` to see:
   - Exact resolved versions and sources (`version_manager` / `node_modules` / `project_venv` / `system`) for `node`, `npm`, `pnpm`, `bun`, `python3`, `uv`, `oxlint`, `tsc`, `biome`, `playwright`, etc. (project-local binaries are inspected statically only and never executed).
   - Project `detected_stacks`, `package_manager` lockfiles, and `package_scripts` (including `uses_node_test: true` warnings).
   - Registered tasks and which ones accept `target_path`.
2. **List tasks**: call `list_project_tasks(project="...")` if you want full task descriptions and live readiness status.
   - Note: heavy/external `package.json` scripts (`live`, `soak`, `e2e`, `stress`, `load`, `bench`, `smoke`, `prod`, etc.) are classified as `tier="task"` and **disabled by default** (`enabled: false`) during auto-scan so they are never triggered accidentally.
3. **Run fast single-file checks during iteration**:
   - When `target_path_mode != "none"`, pass a safe project-relative `target_path`:
     - `run_project_check(project="...", task="node_test", target_path="tests/unit/foo.test.ts")`
     - `run_project_check(project="...", task="oxlint", target_path="src/foo.ts")`
   - Use `tail_lines=80` to focus directly on trailing test/compiler summaries when logs are long.
   - Note: outputs exceeding the limit automatically preserve **first 40% + last 60%** with an omission notice.
4. **Full suite verification before finishing**:
   - Run the full check without `target_path` (e.g., `test`, `lint`, `typecheck`).
   - Run `diagnose_project` for zero-execution multi-language syntax/config diagnostics when useful.
5. **Host Sandbox Note (Gemini Mac Seatbelt)**:
   - Gemini Mac runs local stdio MCP servers inside a macOS Seatbelt sandbox (Bridge itself does not invoke `sandbox-exec`).
   - Therefore, rare tests that invoke nested `sandbox-exec` (which typically report `# SKIP`) or inspect the host-wide process table via `ps` cannot run inside the MCP sandbox.
   - Do **not** retry, bypass, or try workarounds for those specific sandbox-restricted tests. Report clearly which cases were skipped/blocked by the Gemini Mac sandbox and suggest the user run one final full acceptance pass in their host terminal.
6. **Missing or disabled commands**:
   - NEVER try to bypass or request arbitrary shell. Instead, ask the owner to enable the disabled `task` entry or add a safe local command via **Gemini Bridge Manager.app** or `bridge task add <project> <task_id> -- <command...>`.
7. **File editing (optional / non-Connected-Folders hosts)**:
   - Call `prepare_project_changes` first, then `apply_project_change` one step at a time using exact `apply_args`. Stop immediately on user denial, conflict, or unknown state.
