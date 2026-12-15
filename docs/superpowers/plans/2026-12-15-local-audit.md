# Local Audit Cleanup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix confirmed lint, backup, restore, discovery, and daemon CLI errors found during the authorized local audit.

**Architecture:** Keep the existing single-file patcher and standard-library test structure. Remove dead names and add targeted regression tests before each behavioral fix.

**Tech Stack:** Python 3.8+ standard library, `unittest`, Ruff.

**Spec:** Approved in conversation: clone `trustybird/agy-unlock` locally in a separate directory, find and fix confirmed errors, keep existing `exabot-verify` workspace untouched.

## Global Constraints

- Do not modify the original `exabot-verify` workspace.
- Do not change patcher behavior while clearing lint findings.
- Keep audit changes on branch `fix/local-audit`.

## Review Focus

- CLI paths retain same behavior after dead local imports/assignments are removed; verify full unittest suite.
- No unused names remain in project Python sources; verify Ruff.
- `patcher.py` and tests still compile; verify `compileall`.

---

### Task 1: Remove Ruff findings

**Files:**
- Modify: `patcher.py:968-983` — remove unused `json` import and `stored` assignment in `cmd_learn`.
- Modify: `patcher.py:1560-1565` — remove unused `glob` import in `_ls_glob_patterns`.
- Modify: `patcher.py:1630-1633` — remove unused `name` assignment in `find_cli_bins`.

- [x] Remove only the four reported unused imports/assignments.
- [x] Run `python -m ruff check patcher.py tests`; expect no findings.
- [x] Run `python -m unittest discover -s tests -v`; expect all tests pass.
- [x] Run `python -m compileall -q patcher.py tests`; expect exit code 0.
- [x] Review `git diff` and verify no unrelated files changed.

### Task 2: Preserve usable backups and report restore results accurately

**Files:** `patcher.py` (`_looks_patched`, `cmd_restore`), `tests/test_local_audit.py`.

- [x] Reproduce JS backup suffix misclassification, mixed CLI gate backup overwrite, false bulk restore success, and false explicit ASAR restore failure with temporary files.
- [x] Run new tests and record expected failures.
- [x] Classify JS backups by original filename, inspect both binary scanners for patch evidence, and share exact successful restore statuses between command branches.
- [x] Re-run regression tests and full suite.

### Task 3: Exclude rotated backups and directories from discovered targets

**Files:** `patcher.py` (`_is_junk_name`, `_dedup`), `tests/test_local_audit.py`.

- [x] Test discovery with a binary, `.preplansbak.prev`, and matching directory; only the binary should remain.
- [x] Confirm failures before adding backup suffix exclusion and file-only filtering.
- [x] Re-run regression tests and full suite.

### Task 4: Return a failure exit code for invalid daemon intervals

**Files:** `patcher.py` (`daemon_run`, `main`), `tests/test_local_audit.py`.

- [x] Exercise `daemon refresh --poll` with `0`, `-1`, `nan`, `inf`; expect nonzero CLI exit and no polling.
- [x] Confirm failure, then propagate daemon result through `main`; valid refresh must still return success.
- [x] Run full suite, Ruff, compileall, shell syntax and PowerShell parser checks; review complete diff.

## Execution ledger

- Separate clone/branch already created and authorized; use it in place.
- Baseline: 175 tests pass; Ruff reports four dead names.
- Task 1: dead names removed; Ruff passes.
- Ruling: extend lint-only plan to confirmed functional bugs — original request explicitly authorizes finding and fixing project errors; no installed application modifications required.
- Test environment: remove opt-out variable for suite runs; three existing tests assume default auto-update environment. No product fix for that test setup artifact.
- Task 2: four failing regressions observed before fixes; 180/180 tests pass afterward.
- Task 3: two failing regressions observed before fixes; 182/182 tests pass afterward.
- Task 4: invalid intervals fail in four subtests before fix; 184/184 tests pass afterward. Subprocess CLI checks confirm exit 2 for invalid intervals, exit 0 for help/version.
- Verification: Ruff clean, compileall and git diff --check pass; install.sh syntax and all three PowerShell scripts parse successfully.
- Platform limits: Windows/Python 3.12.10 used for runtime tests. macOS/Linux application launch and signing were not exercised.
- Changes remain local and uncommitted on `fix/local-audit`; no installed applications patched during audit.
- Final independent review: no Critical, Important, or Minor findings. Recommendation to remove generated `autoupdate.json` and `autoupdate-error.log` applied.
- Final: Ruling: runtime update-state content excluded from review — generated only by audit commands/tests and deleted from this new clone; cost if wrong would be losing this clone's update-check timestamp/log, not user application data.
- Completion choice: preserve local branch and checkout, matching user's explicit request for a local copy. No push or merge.
