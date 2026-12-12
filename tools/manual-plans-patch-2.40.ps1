# EXPERIMENTAL patch for Antigravity 2.40.0 plans refusal (unified sign-in).
# Candidate: CMP_OFF cmp dword [rdx+0x60],1 / nop / jne -> jne becomes nop*6.
# Confidence LOW-MEDIUM (see python version notes). Backup .preplansbak made
# before writing; restore = copy it back over language_server.exe.
# Prerequisites: Antigravity 2.40.0, standard patch applied (agy-unlock-analog
# >= 2.4.0 unlock), app fully closed.
# Usage: powershell -ExecutionPolicy Bypass -File manual-plans-patch-2.40.ps1 [-Check] [-Path <ls.exe>] [-Force]
param(
    [string]$Path = "$env:LOCALAPPDATA\Programs\Antigravity\resources\bin\language_server.exe",
    [switch]$Check,
    [switch]$Force
)

$script:CmpOff = 0x23B3678
$script:Expect = [byte[]](0x83,0x7A,0x60,0x01, 0x0F,0x1F,0x40,0x00, 0x0F,0x85,0x2F,0x04,0x00,0x00)
$script:PatchedTail = [byte[]](0x90,0x90,0x90,0x90,0x90,0x90)

function Test-BytesEqual([byte[]]$a, [byte[]]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    for ($i = 0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
    return $true
}
function Hex-Of([byte[]]$b) { return ($b | ForEach-Object { $_.ToString("X2") }) -join " " }

if (-not (Test-Path -LiteralPath $Path)) {
    Write-Host "[-] not found: $Path"
    exit 1
}

$fs = [System.IO.File]::OpenRead($Path)
try {
    $fs.Seek($script:CmpOff, [System.IO.SeekOrigin]::Begin) | Out-Null
    $cur = New-Object byte[] 14
    $read = $fs.Read($cur, 0, 14)
    if ($read -ne 14) { throw "short read" }
} finally { $fs.Dispose() }

$alreadyPatched = (Test-BytesEqual $cur[0..7] $script:Expect[0..7]) -and `
    (Test-BytesEqual $cur[8..13] $script:PatchedTail)
if ($alreadyPatched) {
    Write-Host "[ok] already patched at 0x$($script:CmpOff.ToString('X'))"
    exit 0
}
if (-not (Test-BytesEqual $cur $script:Expect)) {
    Write-Host "[-] byte mismatch at 0x$($script:CmpOff.ToString('X')): got $(Hex-Of $cur)"
    Write-Host "    expected cmp [rdx+0x60],1 / nop / jne context - wrong build. ABORT, no writes."
    exit 2
}

Write-Host "[*] candidate bytes OK. file SHA256=$((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash)"
if ($Check) {
    Write-Host "[ok] -Check: patchable, nothing written"
    exit 0
}

if (-not $Force) {
    $running = Get-Process -Name language_server -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "[-] language_server.exe is running - close Antigravity first. ABORT."
        exit 4
    }
}

$bak = "$Path.preplansbak"
if (-not (Test-Path -LiteralPath $bak)) {
    Copy-Item -LiteralPath $Path -Destination $bak
    Write-Host "[+] backup: $bak"
}

$w = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write)
try {
    $w.Seek($script:CmpOff + 8, [System.IO.SeekOrigin]::Begin) | Out-Null
    $w.Write($script:PatchedTail, 0, 6)
    $w.Flush()
} finally { $w.Dispose() }

Write-Host "[+] jne -> nop*6 at 0x$(($script:CmpOff + 8).ToString('X'))"
Write-Host "[+] new SHA256=$((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash)"
Write-Host "[!] restore: copy .preplansbak back over language_server.exe"
exit 0
