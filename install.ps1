<#
Installs patched Sonic Charge plugins over the originals, with a backup.

Run elevated (it writes to Program Files). Example (from a normal shell):

  Start-Process powershell -Verb RunAs -ArgumentList `
    '-NoProfile','-NoExit','-ExecutionPolicy','Bypass','-File', `
    "$PWD\install.ps1"

Rollback: copy the files from the backup folder back over -Dst.
#>
param(
    [string]$Patched = (Join-Path $PSScriptRoot 'patched'),
    [string]$Dst     = 'C:\Program Files\Common Files\VST3\Sonic Charge',
    [string]$Backup  = (Join-Path $PSScriptRoot 'backup_orig')
)
$ErrorActionPreference = 'Stop'
$names = @('Microtonic.vst3','Microtonic Multi.vst3','Synplant.vst3',
           'Bitspeek.vst3','Echobode.vst3','Permut8.vst3')

New-Item -ItemType Directory -Force $Backup | Out-Null
$ok = 0; $fail = 0
foreach ($n in $names) {
    $s = Join-Path $Patched $n
    $d = Join-Path $Dst $n
    $b = Join-Path $Backup $n
    try {
        if (-not (Test-Path $s)) { Write-Host "SKIP  $n (no patched copy)"; continue }
        if ((Test-Path $d) -and -not (Test-Path $b)) { Copy-Item $d $b -Force }   # one-time backup
        Copy-Item $s $d -Force
        $match = ((Get-Item $s).Length -eq (Get-Item $d).Length)
        Write-Host ("OK    $n  installed=$((Get-Item $d).Length) match=$match")
        $ok++
    } catch {
        Write-Host ("FAIL  $n :: " + $_.Exception.Message); $fail++
    }
}
Write-Host "`nDone. installed=$ok failed=$fail"
Write-Host "Rescan the plugin folder in your DAW to pick up the changes."
Write-Host "Rollback: copy `"$Backup`"\*.vst3 back over `"$Dst`"."
