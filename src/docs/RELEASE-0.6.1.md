# Gemini Bridge Local v0.6.1 Release Notes

**Release Date**: 2026-12-23  
**Profile**: `local-v0.6.1-personal-edit`  
**Target Platform**: macOS arm64 (Python 3.12, offline-installable, **zero new dependencies**)

## What's New in v0.6.1

v0.6.1 completes the original v0.6 roadmap: **universal multi-language static checking and configuration diagnostics**, complementing v0.6.0's allowlisted preset commands with zero-configuration, zero-execution, in-process checks.

### 1. Multi-Language `check_project_syntax` (8 Formats)
Upgraded `check_project_syntax` from 3 formats (`python`, `json`, `toml`) to **8 formats**:
- `python`, `json`, `toml` (unchanged stdlib parsers & bounds)
- `yaml` (new bounded linear-time pure-Python parser `local_yaml.py`: detects tab indentation, bad indentation, unterminated strings, invalid escapes, unmatched/unclosed delimiters, invalid mapping entries, undefined aliases, duplicate keys, and rejects unsafe tags such as `!!python/...`; enforces node/alias-expansion budgets against YAML bombs)
- `javascript`, `typescript`, `jsx`, `tsx` (new context-aware linear-time lexer & structural checker `local_js_ts.py`: comments, strings, nested template literals, regex vs division disambiguation, numeric literals, balanced delimiters, JSX/TSX tag matching without breaking TS generics, broken import/export statements, missing operands, stray `else`/`catch`/`finally`)

### 2. New Read-Only MCP Tool: `diagnose_project` (19 Tools Total in Personal Mode)
New zero-execution project-wide static diagnostic tool covering 7 categories:
1. **`syntax`**: `.py`, `.json`, `.toml`, `.yaml`/`.yml`, `.js`/`.mjs`/`.cjs`, `.ts`/`.mts`/`.cts`, `.jsx`, `.tsx` (+ JSONC support for `tsconfig.json` / `jsconfig.json`; line-aware duplicate JSON and YAML keys)
2. **`python`**: missing/escaping relative imports, multi-scope undefined names (with `TYPE_CHECKING`, comprehensions, walrus, `match`, builtins; skips `import *` and annotations), duplicate definitions (exempting `@overload` / `@*.setter` / `@*.getter` / `@*.deleter`), duplicate dict literal keys
3. **`js_ts`**: missing/escaping relative imports (supports extensionless, `/index.*`, and TS ESM `.js` -> `.ts`/`.tsx` mapping) and ESM/CJS mismatch detection
4. **`config`**: `package.json` (field types, `bin`, relative `scripts`, `main`/`module`/`types`), `tsconfig.json`/`jsconfig.json` (`extends`, `files`, `rootDir`), `pyproject.toml` (`dependencies`, `readme`, `license.file`, `testpaths`, `project.scripts` module + function AST check), cross-file `pyproject.toml` vs `package.json` version consistency, and allowlisted relative file-path keys in JSON/YAML/TOML
5. **`web`**: HTML (`<script src>`, `<link href>`, `<img src>`, `<source src>`, duplicate `id`, unclosed core tags) and CSS (comments/strings/braces, `url(...)`, `@import "..."`)
6. **`integrity`**: Git merge conflict markers (ignored inside Markdown fenced code blocks), Unicode bidi control characters (Trojan Source), broken relative Markdown links
7. **`reports`**: safe parsing of existing JUnit XML (rejecting `<!DOCTYPE`/`<!ENTITY`) and JSON test reports

Every `diagnose_project` response includes an explicit `verification_boundary` object distinguishing static diagnostics from runtime execution and functional test verification (`runtime_verified: false`, `functional_tests_verified: false`).

### 3. Owner CLI: `bridge diagnose`
```sh
~/.local/share/gemini-bridge-local-v0.6.1/bridge diagnose <project> [--paths ...] [--categories ...] [--max-findings N] [--json]
```

### 4. Security & Privacy Guarantees
- Zero subprocesses, zero `eval`/`exec`/`importlib`, zero network access, zero new pip packages
- All file access uses `O_NOFOLLOW` dirfd traversal, respects `.gitignore`, and excludes sensitive files (`.env`, private keys, credentials) and symlinks
- Fixed allowlisted reason codes; never leaks raw source contents, secrets, host absolute paths, or raw exceptions
- Strictly isolated from `v0.5.0` and `v0.6.0` installations and profiles
