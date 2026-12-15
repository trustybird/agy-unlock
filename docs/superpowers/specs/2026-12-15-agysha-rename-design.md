# Agysha rename and README redesign

## Intent

Present project under one public name: **Agysha — unlock Antigravity**. Replace the old public identity in CLI output, installers, executable names, update URLs, and README.

## Scope

- Public tool name: `agysha`.
- Repository/update source: `Ezhuk1/agysha`.
- Installer and executable names: `agysha`, `agysha.py`, `agysha.cmd`, `agysha.exe`.
- User-facing paths and help text use Agysha branding.
- Rewrite README as a short Russian guide: what it does, prerequisites, install, core commands, network limitation, rollback, and tests.

## Constraints

- Preserve patch algorithms, command semantics, backup formats, test behavior, and Python 3.8+ standard-library requirement.
- Keep old `.agybak` and `.preplansbak` files readable for rollback.
- Update tests and fixtures for renamed public values.
- Full rename is intentionally breaking for old command/path names; README gives only the new installation path.

## Approaches

1. Documentation-only rename: leaves runtime branding inconsistent.
2. User-facing compatibility rename: keeps old internal/update identifiers, which conflicts with the new repository and release assets.
3. Full public rename: updates all user-facing/runtime identity and repository references while preserving patch data formats. Selected because target repository is already `Ezhuk1/agysha`.

## Validation

- Search confirms no stale public `agy-unlock-analog` or `trustybird/agy-unlock` references remain outside historical design notes.
- Existing and updated tests pass.
- Ruff, compileall, shell syntax, PowerShell parsing, and standalone CLI checks pass.
