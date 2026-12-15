# Internal Refactoring Implementation Plan

> **For agentic workers:** Use `executing-plans` for inline implementation and `requesting-code-review` for final independent review.

**Goal:** Reduce duplicated control flow in the single-file patcher while preserving behavior.

**Architecture:** Small internal helpers; public entry points and distribution stay intact.

**Tech Stack:** Python standard library, unittest, Ruff.

**Spec:** `docs/superpowers/specs/2026-12-15-internal-refactor-design.md`

## Global Constraints

- Preserve all prior audit changes and single-file installation.
- Match existing status/result messages, side effects, error propagation, and exit codes.
- No installed application mutations, remote writes, or commits required.

## Review Focus

- Empty and ambiguous gate sets retain the same summary strings.
- CLI rename-only and already-patched paths preserve their results and backups.
- Target dispatch passes plans/if-needed only to manager and retains runtime monkeypatching.
- Help/version run without an update check; parser defaults remain identical.
- Copying only patcher.py to a fresh directory still supports CLI use.

### Task 1: Characterize current behavior

**Files:** Create `tests/test_refactor.py`.

- [x] Pin manager/CLI summary ordering and empty/partial/ambiguous behavior through current scan APIs.
- [x] Exercise CLI rename-only patch, repeat, clean backup and rollback failure formatting with temporary files.
- [x] Pin parser command defaults and command output against current CLI behavior.
- [x] Run characterization tests and full baseline suite before restructuring.

### Task 2: Share gate summaries and target dispatch

**Files:** Modify `patcher.py` (`scan_manager`, `scan_cli`, `cmd_status`, `cmd_unlock`).

- [x] Introduce `_summarize_gate_results(results: dict) -> str`; delegate manager/CLI aggregation.
- [x] Introduce `_scan_target(kind: str, path: Path)` and `_patch_target(kind: str, path: Path, if_needed: bool = False, plans: bool = True) -> str`; use in status/unlock.
- [x] Run full suite and Ruff.

### Task 3: Consolidate CLI patch transaction

**Files:** Modify `patcher.py` (`do_patch_cli`).

- [x] Share lock/backup/write/scan/finalize stages, preserving rename-only and gate-based results.
- [x] Run full suite and Ruff.

### Task 4: Separate parser and startup hook

**Files:** Modify `patcher.py` (`main`).

- [x] Extract `_build_parser() -> argparse.ArgumentParser` and `_startup_autoupdate() -> None`; preserve dispatch and argument defaults.
- [x] Run full suite, Ruff, compileall, diff check, standalone copied-script CLI checks.
- [x] Request read-only independent review; address concrete issues and record validation.

## Ledger

- Decision: use existing separate clone/branch and implement inline; original refactor request authorizes reversible restructuring without another approval round.
- Existing dirty files are the completed audit; preserve them. Record current patcher SHA-256 and a temporary baseline snapshot before edits.
- Refactoring tests characterize existing behavior before extraction; no product behavior addition is intended.
- Baseline snapshot: `C:\Users\ezhik\AppData\Local\Temp\opencode\agy-unlock-refactor-20261215\patcher-before.py`, SHA-256 `C969D59E9F33F5781F9EDDEF594F0904C2F20ECC51B6D13826AA1C706CE6CA64`.
- Task 1: seven characterization tests pass against the saved pre-refactor implementation; full suite 191/191. Corrected initial test expectation for existing rename-only repeat error after observing actual implementation; preserved that behavior.
- Task 2: shared summaries and target dispatch implemented; 191/191 tests and Ruff pass.
- Task 3: common CLI write transaction implemented; 191/191 tests and Ruff pass.
- Task 4: parser/startup extraction implemented; 191/191 tests, Ruff, compileall and diff whitespace pass. Eight standalone before/after CLI runs match stdout/stderr/exit codes exactly (help, version, command help and invalid poll). Copied script runs alone in an empty directory.
- Additional parser verification: compared handler calls and return codes before/after for nine default command invocations (`status`, `unlock`, `restore`, `sign`, `daemon`, `learn`, `sigs`, `plans`, `plans --check`) with external command handlers replaced; all match.
- Final independent review requested against pre-refactor snapshot, so previous audit fixes are excluded from review scope.
- Final independent review complete: no Critical, Important, or Minor findings. Platform signing was unchanged and not tested on macOS; supplied test results independently verified by a final 191/191 suite run.
- Publication authorized by user: push completed audit and refactor to `https://github.com/Ezhuk1/agysha`, preserving upstream history. Git remote initially has no refs.
