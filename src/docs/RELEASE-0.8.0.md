# Gemini Bridge Local v0.8.0 Release Notes

**Release Date**: 2026-12-23  
**Profile**: `local-v0.8.0-personal-edit`  
**Target Platform**: macOS 14.0+ arm64 (Python 3.12 backend + native SwiftUI `Gemini Bridge Manager.app`)

## Why v0.8.0 Focuses on the Safe Local Toolchain Gateway
Real-world collaboration in Gemini Mac showed that native Connected Folders and `@Git` already cover most file reading/editing and basic Git tasks, whereas Gemini Mac's sandbox cannot access host developer toolchains (`nvm` Node 24, `npm`, `pnpm`, `bun`, `uv`, `oxlint`, etc.). v0.8.0 makes Gemini Bridge the safe, reliable host execution gateway for testing, linting, and verification.

## What's New in v0.8.0

### 1. Deterministic Version-Manager PATH Discovery
- Safely discovers trusted developer bin directories (owned by root or current user, non-world-writable) in deterministic order:
  - `nvm` (`~/.nvm/alias/default` -> matching highest semver in `~/.nvm/versions/node/v*/bin`)
  - `fnm` (`~/.local/share/fnm` / `~/Library/Application Support/fnm`)
  - `volta` (`~/.volta/bin`), `mise` (`~/.local/share/mise/shims`), `asdf` (`~/.asdf/shims`)
  - `~/.bun/bin`, `~/.deno/bin`
  - Standard macOS prefixes (`/opt/homebrew/bin`, `~/.local/bin`, `~/.cargo/bin`, `/usr/local/go/bin`, `~/go/bin`, `/usr/local/bin`, `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`)

### 2. Expanded Safe Allowlist & Anti-Bun-Hijack Scanner
- **Node native test runner**: `node --test` (including `--experimental-strip-types`, `--test-name-pattern`, safe enum `--test-reporter`, `--test-concurrency`, `--test-timeout`, and project-relative `target_path`) classified as `LOW`/`check`. Inline eval/preload flags (`-e`, `--eval`, `-r`, `--require`, `--import`, `--env-file`, `--test-reporter-destination`, `--watch`) remain blocked.
- **Expanded Node script extensions**: `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`.
- **New allowlisted tools**: `oxlint`, `tsx`, `mocha`, `playwright test`, `stylelint`, `bandit`, `shellcheck`, `ctest`, `cmake --build`, and `deno` (`test`/`check`/`lint`/`fmt` only, network/all permissions blocked).
- **Smarter `package.json` scanning**:
  - Strict lockfile precedence: `package-lock.json` (`npm`) → `pnpm-lock.yaml` (`pnpm`) → `yarn.lock` (`yarn`) → `bun.lock*` (`bun`).
  - Anti-Bun-hijack rule: when `package.json` scripts invoke `node --test` / `node:test`, prefers `npm`/`pnpm` over `bun`.
  - Scans colon-namespaced scripts (`test:*`, `unit:*`, `lint:*`, `typecheck:*`, `check:*`, `verify:*`, `format:*`).
  - Auto-recommends single-file-capable `node_test`, `oxlint`, `eslint`, `biome_check`, `vitest`, `jest`, and `shellcheck` candidates.
  - Appends `-- <target_path>` automatically for `npm`/`pnpm` scripts when `target_path` is passed.

### 3. Head 40% + Tail 60% Smart Output Truncation & `tail_lines`
- Bounded streaming `_HeadTailBuffer` preserves the first 40% and last 60% of `stdout`/`stderr` with an explicit omission notice, UTF-8 boundary trimming at both ends, ANSI stripping, and secret/path redaction.
- Optional `tail_lines` (1–500) parameter on `run_project_check` and `run_project_task`.

### 4. New Read-Only Tool: `inspect_toolchain` (20 Fixed-Schema Tools) + `bridge toolchain`
- Reports discovered bin dirs, resolved host runtime versions/paths (home redacted to `~`), project stacks, lockfiles, `package.json` script summaries (flagging `uses_node_test`), and registered task summaries.
- Zero arbitrary shell, zero network package installs, zero execution of project code.

### 5. Updated `Gemini Bridge Manager.app`
- Shows discovered host toolchain chips in **白名单命令 (Tasks)** with redacted path tooltips and a refresh button.
- Displays a **「支持单文件」** badge on tasks supporting `target_path`.
- Reports **20** fixed MCP tools for v0.8.0+ installations (keeping **19** for v0.7.0 side-by-side compatibility).
