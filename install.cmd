@echo off
REM agy-unlock-analog installer shim (Windows CMD)
REM
REM This file intentionally contains NO download, verification or run logic
REM of its own: everything is delegated to install.ps1, which installs only
REM a signature-verified patcher.py and never runs it (docs/release-verification.md).
REM One-line install:
REM   curl -fsSL https://raw.githubusercontent.com/Ivan-Mor/agy-unlock/main/install.cmd -o install.cmd && install.cmd && del install.cmd
setlocal
set "SCRIPTDIR=%~dp0"
if exist "%SCRIPTDIR%install.ps1" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPTDIR%install.ps1" %*
  exit /b %ERRORLEVEL%
)
if exist "%CD%\install.ps1" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\install.ps1" %*
  exit /b %ERRORLEVEL%
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/Ivan-Mor/agy-unlock/main/install.ps1 | iex"
exit /b %ERRORLEVEL%
