# Gemini Bridge Local v0.8.1 Release Notes

**Version**: `0.8.1`  
**Profile**: `local-v0.8.1-personal-edit`  
**Compatibility**: Side-by-side install; does not touch `v0.8.0`, `v0.7.0`, or earlier prefixes.

## What's Improved in v0.8.1
Based on real-world Task-Mode Gemini testing on TypeScript/Node.js repositories:

1. **Safer default classification for external / heavy `package.json` scripts**
   - Scripts containing tokens such as `live`, `soak`, `e2e`, `stress`, `load`, `bench`, `benchmark`, `perf`, `smoke`, `real`, `prod`, `production`, `canary`, or `chaos` (for example `test:live`, `test:oc03-live`, `test:oc09-live`, `test:soak`) are now classified as `MEDIUM` / `tier: "task"` instead of read-only `check`.
   - When auto-scanned via `bridge task scan --apply`, `bridge add --scan-tasks`, or the Manager App, those scripts are imported as **disabled by default** (`enabled: false`), while ordinary `test:unit`, `test:integration`, `test:fault`, `test:security`, `check:release`, `node_test`, and `oxlint` remain `check` and enabled.
   - `apply_scanned_tasks` now also returns `added_enabled` and `added_disabled` (keeping `added` for backward compatibility).

2. **Zero-execution static version lookup for aliased `node_modules/.bin/*` tools**
   - `inspect_toolchain` / `bridge toolchain` now resolves static package versions when the binary name differs from the npm package name (`tsc` → `typescript`, `biome` → `@biomejs/biome`, `playwright` → `@playwright/test` / `playwright` / `playwright-core`), with a safe bounded `O_NOFOLLOW` parent lookup strictly inside `node_modules` for pnpm layouts.
   - Project-local binaries are still never executed.

3. **Manager App & Skill Polish**
   - `Gemini Bridge Manager.app` (`0.8.1`) displays a `默认关闭` badge for heavy/external scan recommendations and reports enabled vs default-disabled counts separately.
   - Skill `gemini-bridge-local-v081` documents the expected macOS Seatbelt sandbox limitation when Gemini Mac runs stdio MCP processes (nested `sandbox-exec` tests and host-wide `ps` inspection must be run in the owner's host terminal).
