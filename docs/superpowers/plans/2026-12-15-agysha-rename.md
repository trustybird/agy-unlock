# Agysha Rename Implementation Plan

> **For agentic workers:** Use `executing-plans` for inline implementation; run `requesting-code-review` before completion.

**Goal:** Rename the product to Agysha and replace its long README with a concise Russian guide.

**Architecture:** Preserve single-file Python distribution and patch behavior; update runtime, installers, build outputs, tests, and documentation as one coordinated change.

**Tech Stack:** Python 3.8+ standard library; PowerShell, CMD, POSIX shell.

**Spec:** `docs/superpowers/specs/2026-12-15-agysha-rename-design.md` (approved).

## Global Constraints

- Product title: `Agysha - unlock Antigravity`; command and executable: `agysha` / `agysha.exe`.
- Repository: `Ezhuk1/agysha`; environment variables: `AGYSHA_BASE_URL`, `AGYSHA_NO_UPDATE`.
- Preserve patch logic, `.agybak` and `.preplansbak` formats, and legacy alternate-backup recovery.
- Keep test coverage for version parsing and compatibility with old `-analog` version strings.
- Do not install or patch applications on this machine.

## Review Focus

- The source updater accepts new plain-version payloads but rejects wrong versions and syntax errors.
- The frozen updater selects `agysha.exe`, requires a matching digest, and rolls back failed replaces.
- New opt-out setting skips network/state changes; legacy opt-out remains supported for existing users.
- All installers, task registrations, and daemon self-process filters use consistent Agysha names.
- README retains the server/network caveat and gives working platform-specific install and restore commands.

### Task 1: Complete Agysha identity in runtime

**Files:** `patcher.py`; tests: `test_branding.py`, `test_autoupdate.py`, `test_regressions_2413.py`.

- [x] Set `TOOL_NAME="agysha"`, `VERSION="2.4.13"`, source repository `Ezhuk1/agysha`, release asset `agysha.exe`, update environment `AGYSHA_NO_UPDATE`.
- [x] Keep reading legacy `AGY_UNLOCK_NO_UPDATE`; disable updates if either supported variable is truthy and isn't `0`.
- [x] Update title, user-facing commands, banner repository, daemon self-exclusion and update validation.
- [x] Run branding/autoupdate tests, then full suite and Ruff.

### Task 2: Rename installers, builders, and helper docs

**Files:** `install.ps1`, `install.cmd`, `install.sh`, `build.ps1`, `build-exe.cmd`, `tools/manual-plans-patch-2.40.py`, `tools/manual-plans-patch-2.40.ps1`.

- [x] Install `agysha.py` and `agysha.cmd` under Agysha paths; executable builders emit `agysha.exe`.
- [x] Use `AGYSHA_BASE_URL`, GitHub `Ezhuk1/agysha`, and `agysha` command consistently.
- [x] Parse all PowerShell scripts and run `bash -n install.sh`.

### Task 3: Short README and final verification

**Files:** `README.md`; all files above.

- [x] Replace README with concise sections: description/limits, prerequisites/install, commands, diagnosis/network, rollback, tests.
- [x] Run all tests, Ruff, compileall, installer syntax checks and standalone CLI check.
- [x] Search active product files for old command/repository names; allow historical docs, source attribution and explicitly tested compatibility settings only.
- [x] Independent review; fix any concrete regression and rerun verification.
- Publish the verified commit to the previously authorized `agysha/main` with fast-forward only; verify remote SHA at finish.

## Current Progress

- Approved design: full rename; README title and scope fixed.
- Added `tests/test_branding.py`, updated updater fixtures to new asset/repository/plain version.
- TDD red observed: all five branding tests fail against old identity; four updater failures and one API fallback error are expected until source/release references update.
- Tasks 1–2 verified: 196 tests pass; Ruff and installer syntax checks pass.
- README rewritten to 63 lines. Standalone version/help and compileall pass. Old repository appears only in source attribution and historical notes; old opt-out and backup lookup remain for compatibility.
- Independent review: no runtime regressions, one important documentation issue corrected. Rollback instructions explicitly stop active Linux/Windows daemons before uninstall/restore; macOS uninstall already unloads its agent. No deferred findings.
- Final suite after review correction: 196 tests pass; diff whitespace check passes. Publish target remains the previously authorized `agysha/main`.
