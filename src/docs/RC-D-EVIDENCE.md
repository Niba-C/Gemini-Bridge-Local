# Acceptance evidence: predecessor vs. packaged candidate

## Actual Gemini Mac run (RC-D predecessor)

The installed RC-D candidate ran once in a new Gemini task-mode chat, using an isolated synthetic project and its connection-bound local stdio launcher. No complete file access, automatic approvals or production configuration were used. The owner reported three native “Allow once” approvals and no extra approval. App evidence was cross-checked against read-only locally owned workspace and audit evidence.

| Expected flow | Observed |
|---|---|
| One fixed project check, before edit | RED, exit 1, bridge-20261217-d50d27ef139e |
| Edit only warning=75 to warning=45 | SHA-bound patch; limit=60 and notes.txt unchanged |
| The same fixed check, after edit | GREEN, exit 0, bridge-20261217-9d3b01ba600c |
| Audit | The same tool suffix df23e1c8f558; each job had one starting, one started, and one terminal row in that order |

The original private Mac state and panel evidence were inspected by the project coordinator, not included in this archive. Local evidence locations relative to the isolated RC-D live root: project/schedule.txt, project/notes.txt, install/state/audit.sqlite3 and install/state/task-history/. The separate preflight never consumed the actual run's baseline. It used a different install and synthetic checkout. A full application restart made the missing form reappear once on the tested host; it is only an observation, not a fallback that overrides permission checks.

## What changed for the RC-E private package

- The existing AWK program, task schemas, stdio and native supervision code are unchanged.
- Removed Python registration from the private candidate, including acceptance of a legacy/manual Python task record. Changed the installation marker and default prefix so the prototype does not reuse the old test setup by accident. Python stays an earlier explicitly trusted, isolated experiment, not a feature or permission promise of this package.
- Added a clean sample, operator instructions and reproducible packaging. No executable venv or wheels are in the archive.
- On the predecessor, the Mac raw installed test suite was 3/3 and the native Phase 6 regression was 25/25. Package tests and independent review must be recorded against the exact ZIP digest. RC-D's live host result is **not** a repeat of the actual test on RC-E package bytes.

No supported automatic approval, arbitrary programs, cross-disconnect execution, Windows/Linux release, concurrent-edit qualification, duplicate-start idempotency guarantee, or public release is implied.

