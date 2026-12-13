# Plans gate in unlock Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make one `unlock` apply both the standard manager auth gates and the 2.40 plans-refusal gate.

**Architecture:** Reuse the existing `_patch_plans_refusal()` and `.preplansbak` backup. Add a `plans` parameter to `do_unlock()` so every call path (CLI, interactive menu, daemon, learn) gets the gate. Surface the plans outcome in the returned status string, which `patch_ok()` already accepts via `startswith`. Add `--no-plans` as opt-out.

**Tech Stack:** Python 3.8+, stdlib only, `unittest` + `unittest.mock`, PyInstaller via `build.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-13-plans-gate-in-unlock-design.md`

## Global Constraints

- stdlib only in `patcher.py` — no new dependencies.
- Existing status protocol: success strings must start with `patched` or `already-patched`; never emit `sign-error` on success.
- `plans` gate is 2.40-only: `not-found` is a silent skip, not a failure.
- Backup name stays `language_server.exe.preplansbak`; manual rollback stays documented.
- Version floor for the feature: upstream 2.4.5-analog (the version that has `PLANS_GATE`).

## Review Focus

- Already-patched manager: `unlock` must still try `plans` — Task 1 test.
- Non-2.40 binary without `PLANS_GATE` signature: `unlock` stays successful — Task 1 test.
- `--no-plans`: gate must not be touched — Task 2 test.
- `ambiguous` / write error from plans patch: shown in result, base status preserved — Task 1 test.
- Menu / daemon / learn paths: default `plans=True` because they call `do_unlock()` without the flag — Task 1 code + Task 3 smoke check.

---

### Task 0: Sync repo to upstream 2.4.5

**Files:** `D:\NEW AGY` (git working tree)

- [ ] **Step 1: Check worktree clean**

Run: `git -C "D:\NEW AGY" status --short`
Expected: empty output (only untracked docs from spec step; no modified tracked files).

- [ ] **Step 2: Fetch and fast-forward**

Run: `git -C "D:\NEW AGY" fetch origin && git -C "D:\NEW AGY" merge --ff-only origin/main`
Expected: fast-forward to upstream HEAD `72e85eb...`.

- [ ] **Step 3: Verify baseline**

Run: `python "D:\NEW AGY\patcher.py" version`
Expected: `agy-unlock-analog 2.4.5-analog` (or newer).
Run: `python -m unittest discover -s tests -v` from `D:\NEW AGY`.
Expected: existing tests pass.

- [ ] **Step 4: Commit design docs if untracked**

Run: `git -C "D:\NEW AGY" add docs/superpowers && git -C "D:\NEW AGY" commit -m "docs: design plans gate in unlock"`
Expected: docs committed; working tree clean of docs.

### Task 1: Integrate plans patch into do_unlock

**Files:**
- Modify: `patcher.py` — `do_unlock()` and a new helper near it.
- Test: `tests/test_plans_unlock.py` (create).

**Interfaces:**
- Consumes: `_patch_plans_refusal(path, check_only=False) -> (status, off)` (existing, defined later in the module), `scan_manager()`, `_already_patched()`, `patch_ok()`.
- Produces: `do_unlock(target_path: Path, if_needed: bool = False, plans: bool = True) -> str`; result strings `...;plans`, `...;plans-already`, `...;plans-ambiguous`, `...;plans-error:<e>`.

- [ ] **Step 1: Write failing tests**

Create `tests/test_plans_unlock.py` with `unittest.TestCase`, importing `patcher` from repo root. Mock `patcher.scan_manager`, `patcher._already_patched`, `patcher._patch_plans_refusal`, `patcher._locked_win`, `patcher._ensure_backup`, `patcher._mac_write`, `patcher._mac_finalize` as needed. Cases:
1. `manager already patched + plans patchable` → `_patch_plans_refusal` called once, result `already-patched;plans`, `patch_ok(result)` is True.
2. `manager already patched + plans not-found` → result exactly `already-patched`, no `;plans`.
3. `manager already patched + plans ambiguous` → result `already-patched;plans-ambiguous`.
4. `plans=False` → `_patch_plans_refusal` not called.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m unittest tests.test_plans_unlock -v` from `D:\NEW AGY`.
Expected: FAIL (`do_unlock() got an unexpected keyword argument 'plans'` or result mismatch).

- [ ] **Step 3: Implement helper + parameter**

In `patcher.py`, add `_unlock_plans_after(target_path: Path, base: str) -> str`:
- call `_patch_plans_refusal(target_path)` inside `try/except OSError`;
- map `patched` → `f"{base};plans"`, `already` → `f"{base};plans-already"`, `ambiguous` → `f"{base};plans-ambiguous"`, `not-found` → `base`, exception → `f"{base};plans-error:{e}"`.
Change signature to `do_unlock(target_path: Path, if_needed: bool = False, plans: bool = True)`.
In the `st == "patched"` early-return branch, call `_unlock_plans_after` when `plans` is True; otherwise return as before.
At the successful end of `do_unlock` (after `_mac_finalize`), route the final `"patched"`/`f"patched:{serr}"` string through `_unlock_plans_after` when `plans` is True. Do not call it on error returns (`not-found`, `pattern-not-found`, `locked`, `read-error`, `verify-failed`).

- [ ] **Step 4: Run tests to verify pass**

Run: `python -m unittest tests.test_plans_unlock -v`
Expected: 4 tests PASS.
Run: `python -m unittest discover -s tests -v`
Expected: all tests PASS.

- [ ] **Step 5: Commit**

Run: `git add patcher.py tests/test_plans_unlock.py && git commit -m "feat(unlock): apply plans gate by default"`

### Task 2: Add --no-plans CLI opt-out

**Files:** Modify `patcher.py` — `cmd_unlock()`, `main()`.

**Interfaces:**
- Consumes: `cmd_unlock(sel, if_needed, explicit, plans=True)`, `do_unlock(..., plans=...)` from Task 1.
- Produces: `unlock [target] [--if-needed] [--path PATH] [--no-plans]`.

- [ ] **Step 1: Write failing test**

Add to `tests/test_plans_unlock.py`: mock `patcher.cmd_unlock`, call `patcher.main(["unlock", "manager", "--no-plans"])`, assert `cmd_unlock` called with `("manager", False, None, False)`; assert argparse accepts the flag (no SystemExit).

- [ ] **Step 2: Run test to verify failure**

Run: `python -m unittest tests.test_plans_unlock -v`
Expected: FAIL — unrecognized argument `--no-plans`.

- [ ] **Step 3: Implement flag**

Add `--no-plans` (`action="store_false"`, `dest="plans"`) to the `unlock` subparser in `main()`. Change `cmd_unlock(sel, if_needed, explicit, plans=True)` and pass `plans` into both `do_unlock()` calls inside it. Pass `args.plans` from `main()` dispatch. Leave interactive/daemon/learn calls untouched — they use the default True.

- [ ] **Step 4: Run tests to verify pass**

Run: `python -m unittest tests.test_plans_unlock -v`, then `python -m unittest discover -s tests -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Run: `git add patcher.py tests/test_plans_unlock.py && git commit -m "feat(cli): add --no-plans opt-out"`

### Task 3: Docs, full verification, build exe

**Files:** Modify `README.md`.

- [ ] **Step 1: Update README**

Document that `unlock` now applies the 2.40 plans gate as well; `plans` command remains for manual re-apply/check; rollback via `.preplansbak` with app closed; mention `--no-plans`.

- [ ] **Step 2: Full verification**

Run from `D:\NEW AGY`: `python -m unittest discover -s tests -v` → all pass.
Run: `python patcher.py version` → correct version.
Run: `python patcher.py unlock --help` → `--no-plans` visible.
Run: `python patcher.py plans --check` → does not modify binary.

- [ ] **Step 3: Build exe**

Run: `powershell -ExecutionPolicy Bypass -File build.ps1` from `D:\NEW AGY`.
Expected: `dist\agy-unlock-analog.exe` created, version/help match.
Run: `dist\agy-unlock-analog.exe plans --check` → no writes.

- [ ] **Step 4: Commit**

Run: `git add README.md && git commit -m "docs: describe plans gate in unlock"`
Expected: working tree clean.
