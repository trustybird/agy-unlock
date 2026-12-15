# Internal refactoring

## Intent

Refactor the local clone after the completed bug audit. Make repeated control flow easier to maintain while preserving command output, exit codes, byte transformations, backup behavior, and the prior uncommitted fixes.

## Constraints

- Keep `patcher.py` independently installable: installers and source auto-update distribute this single file.
- Use only the standard library. Preserve existing callable entry points, signatures, and test monkeypatch boundaries.
- Keep changes local on `fix/local-audit`. Do not run patch/install/update against installed applications.

## Approaches

1. Split into a Python package: clearer physical boundaries, but requires changing all installers and source auto-update. Disproportionate for this refactoring pass.
2. Extract internal helpers within `patcher.py`: removes repeated policy and clarifies responsibilities while preserving single-file delivery. Selected as the implementation decision under the user's refactoring request.
3. Cosmetic formatting alone: small diff but leaves the maintenance problems intact.

## Design

- Share aggregation of manager/CLI gate results with deterministic formatting and unchanged empty/ambiguous/partial semantics.
- Share target scan/patch dispatch used by CLI status and unlock commands. Resolve function names at call time so existing tests and extensions can still substitute handlers.
- Give CLI binary patching one lock/backup/write/verify/finalize path; retain rename-only result strings and verification suffixes.
- Extract argument parser construction and the startup update hook from `main`. Retain parsing before the update hook and skip behavior for `version`, `update`, and help.
- Verify consumer behavior with temporary files, existing regression tests, characterization tests for command outputs and gate summaries, and standalone copied-script checks.

## Validation limits

Runtime platform is Windows/Python 3.12. Cross-platform signing still relies on existing mocked tests. This pass changes structure, not signature algorithms or platform signing policy.
