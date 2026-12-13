# License rename gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `unlock` rename the `license_required` protobuf field so 2.40 fresh logins stop failing with `license_required`.

**Architecture:** Parameterize the existing `ineligible` rename helpers, add a second field pair with its own descriptor prefixes, expose it as `license-rename` in `scan_manager`, and patch it from `do_unlock`. Same-length replacements keep PE layout and `.agybak` rollback intact.

**Tech Stack:** Python 3.8+, stdlib, `unittest`, PyInstaller via `build.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-13-license-rename-gate-design.md`

## Global Constraints

- Same length: `license_required` (16) → `licenxe_required`, `licenseRequired` (15) → `licenxeRequired`.
- Do not modify `LicenseRequiredInfo` (capital L) — it is a type name, not the field.
- Existing `ineligible` rename behavior and tests must remain unchanged.
- Stdlib only. Status protocol: success strings still start with `patched`/`already-patched`.

## Review Focus

- Fresh 2.40 binary: `license_rename_state` = `unpatched`, `scan_manager` includes `license-rename` — Task 1 test.
- Already patched: `rename_state` and `license_rename_state` both patched → `unlock` returns already — Task 2 test.
- Partial state (old rename only): `do_unlock` applies license rename too — Task 2 test.
- Type name `LicenseRequiredInfo` must not change — Task 1 test.
- No field present (older build): state `unknown`, skipped, no failure — Task 1 test.

---

### Task 1: Parameterized rename helpers + license field state

**Files:** Modify `patcher.py` near `RENAME_FROM`; Test: `tests/test_license_rename.py` (create).

**Interfaces:**
- Consumes: existing `_scan_rename_offsets`, `_filter_rename_offsets`, `rename_state`, `_apply_rename`.
- Produces: `LICENSE_RENAME_FROM/to`, `license_rename_state(data) -> tuple[str,int]`, `_apply_license_rename(data) -> tuple[bytes,int]`; helpers take optional `pattern`, `to`, `prefixes` with existing defaults.

- [ ] **Step 1: Write failing tests**

Create `tests/test_license_rename.py` with cases:
1. `license_rename_state` on bytes `b"\x0a\x10license_required\x52\x0flicenseRequired"` plus Go tag `b"name=license_required,json=licenseRequired,proto3"` → `("unpatched", 4)`.
2. After `_apply_license_rename`, state → `("patched", 4)`; bytes contain `licenxe_required` and `licenxeRequired`; `b"LicenseRequiredInfo"` unchanged.
3. `license_rename_state(b"no field here")` → `("unknown", 0)`.
4. Existing `ineligible` helpers still give their old results (`tests/test_rename_gate.py` unchanged).

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m unittest discover -s tests -p test_license_rename.py -v`
Expected: FAIL (`license_rename_state` not defined).

- [ ] **Step 3: Implement**

Add constants and parameterized helpers; keep current call sites working via defaults. `_filter_rename_offsets` uses `len(pattern)` and the supplied prefixes. Add `license_rename_state` / `_apply_license_rename` using `LICENSE_RENAME_FROM/TO` and prefixes `(\x0a\x10, \x52\x0f, name=, json=)`.

- [ ] **Step 4: Run tests to verify pass**

Run: `python -m unittest discover -s tests -p test_license_rename.py -v` → PASS.
Run: `python -m unittest discover -s tests -v` → all PASS.

- [ ] **Step 5: Commit**

`git add patcher.py tests/test_license_rename.py && git commit -m "feat(rename): add license_required field gate"`

### Task 2: Wire into scan_manager and do_unlock

**Files:** Modify `patcher.py` — `scan_manager`, `do_unlock`; Test: `tests/test_license_rename.py`.

**Interfaces:**
- Consumes: `license_rename_state`, `_apply_license_rename` from Task 1.
- Produces: `scan_manager` result key `license-rename`; `do_unlock` patches it.

- [ ] **Step 1: Write failing tests**

Add cases using the same synthetic-binary helper style as `tests/test_plans_unlock.py` (mock only `exec_info`):
1. `scan_manager` on bytes with auth patched, `ineligible` patched, license field unpatched → state `partial-...` and `res["license-rename"][0] == "unpatched"`.
2. `do_unlock` on that binary → both `licenxe...` values present, result starts `patched`.
3. Already patched license field → result starts `already-patched`, no second write.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m unittest discover -s tests -p test_license_rename.py -v`
Expected: FAIL (no `license-rename` key).

- [ ] **Step 3: Implement**

In `scan_manager`, after `rename_state`, call `license_rename_state(data)`; if != `unknown`, set `results["license-rename"] = (state, None)`. In `do_unlock`, set `license_needed = license_rename_state(data)[0] in ("unpatched", "partial")`; include it in the `if not jobs and not rename_needed` guard; after `_apply_rename`, call `_apply_license_rename`.

- [ ] **Step 4: Run tests to verify pass**

Run the focused test, then full suite → all PASS.

- [ ] **Step 5: Commit**

`git add patcher.py tests/test_license_rename.py && git commit -m "feat(unlock): apply license rename gate"`

### Task 3: Version, docs, exe, release

**Files:** Modify `patcher.py` (VERSION = `2.4.7-analog`), `README.md`.

- [ ] **Step 1: Update README**

Describe the new `license-rename` gate, why it is needed after `plans`, and that `.agybak` rollback still covers it.

- [ ] **Step 2: Verify**

Run: `python -m unittest discover -s tests -v` → all PASS.
Run: `python patcher.py version` → `2.4.7-analog`.
Run: `python patcher.py status` on this PC → `license-rename=unpatched` before patch, `patched` after.

- [ ] **Step 3: Build and release**

Run: `powershell -ExecutionPolicy Bypass -File build.ps1`.
Create GitHub release `v2.4.7` with the exe and release notes (user-approved).

- [ ] **Step 4: Commit**

`git add README.md patcher.py && git commit -m "chore: release 2.4.7" && git push origin main`
