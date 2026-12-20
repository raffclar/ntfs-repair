#Requires -Version 7
<#
.SYNOPSIS
Compares ntfs-repair with Windows chkdsk on the image fixtures.

.DESCRIPTION
For each fixture, the script wraps the volume in a fixed VHD, mounts it read-only, and runs
"chkdsk X:" (read-only check). It checks three things:
  1. Windows chkdsk finds no problem on every base image with 512-byte sectors. (A fixed VHD has
     512-byte sectors, so Windows does not mount a volume with 4096-byte sectors from it.)
  2. Windows chkdsk finds a problem on every damaged case (reported, not enforced).
  3. Windows chkdsk finds no problem on every case after "ntfs-repair repair".
Item 3 is the important one: it shows that our repairs give volumes that Windows accepts.

The script needs administrator rights (Mount-DiskImage). The GitHub Windows runners have them.
It never touches a real disk: it mounts only the VHD files that it makes in -Work.
#>
param(
    [Parameter(Mandatory)] [string] $Tools,
    [Parameter(Mandatory)] [string] $Fixtures,
    [Parameter(Mandatory)] [string] $Work
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
# Use full paths. A native command does not find a relative path that has no ".\".
$Tools = (Resolve-Path $Tools).Path
$Fixtures = (Resolve-Path $Fixtures).Path
$Work = (Resolve-Path $Work).Path

# The artifact keeps the folders under build/msvc-release, so a tool can be in a subfolder.
function Find-Tool([string] $Name) {
    $found = Get-ChildItem -Path $Tools -Filter $Name -File -Recurse | Select-Object -First 1
    if (-not $found) { throw "$Name is not in $Tools" }
    return $found.FullName
}
$fixture = Find-Tool 'ntfs-fixture.exe'
$chkdsk = Find-Tool 'ntfs-repair.exe'

function Invoke-WindowsChkdsk([string] $Image, [string] $Name) {
    $vhd = Join-Path $Work "$Name.vhd"
    & $fixture to-vhd $Image $vhd
    if ($LASTEXITCODE -ne 0) { throw "to-vhd failed for $Name" }
    $disk = Mount-DiskImage -ImagePath $vhd -Access ReadOnly -PassThru | Get-Disk
    try {
        $volume = $null
        for ($i = 0; $i -lt 20 -and -not $volume; $i++) {
            $volume = $disk | Get-Partition | Get-Volume | Where-Object DriveLetter
            if (-not $volume) { Start-Sleep -Milliseconds 500 }
        }
        if (-not $volume) {
            $part = $disk | Get-Partition | Select-Object -First 1
            $part | Add-PartitionAccessPath -AssignDriveLetter
            $volume = $part | Get-Volume
        }
        $letter = "$($volume.DriveLetter):"
        $log = Join-Path $Work "$Name.txt"
        & chkdsk.exe $letter *> $log
        return $LASTEXITCODE
    } finally {
        Dismount-DiskImage -ImagePath $vhd | Out-Null
        Remove-Item $vhd -Force
    }
}

$manifest = Get-Content (Join-Path $Fixtures 'manifest.json') -Raw | ConvertFrom-Json
$failures = [System.Collections.Generic.List[string]]::new()
$rows = [System.Collections.Generic.List[string]]::new()

foreach ($base in $manifest.bases) {
    $img = Join-Path $Work "$($base.name).img"
    & $fixture materialize $Fixtures $base.name $img
    if ($LASTEXITCODE -ne 0) { throw "materialize failed for $($base.name)" }
    # A fixed VHD has 512-byte sectors. Windows does not mount a volume whose boot sector gives
    # another sector size (it says RAW), so such a volume cannot be checked here.
    $boot = [byte[]]::new(512)
    $stream = [System.IO.File]::OpenRead($img)
    try { [void]$stream.Read($boot, 0, $boot.Length) } finally { $stream.Dispose() }
    $sector = [System.BitConverter]::ToUInt16($boot, 11)
    if ($sector -ne 512) {
        $rows.Add("| $($base.name) | base | | | skip ($sector-byte sectors: a fixed VHD has 512-byte sectors) |")
        Remove-Item $img
        continue
    }
    $code = Invoke-WindowsChkdsk $img $base.name
    # A base without expect_clean must check clean, as in tests/unit/test_fixtures.cpp.
    $expectClean = if ($null -eq $base.expect_clean) { $true } else { [bool]$base.expect_clean }
    $ok = ($code -eq 0) -eq $expectClean
    $rows.Add("| $($base.name) | base | $code | | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
    if (-not $ok) { $failures.Add("base $($base.name): chkdsk exit $code") }
    Remove-Item $img
}

foreach ($case in $manifest.cases) {
    $img = Join-Path $Work "$($case.name).img"
    & $fixture materialize $Fixtures $case.name $img
    if ($LASTEXITCODE -ne 0) { throw "materialize failed for $($case.name)" }
    $damaged = Invoke-WindowsChkdsk $img "$($case.name).damaged"

    $repairArgs = @('repair', '--yes', '--quiet', '--no-progress', '--allow-data-loss', '--undo-file', "$img.undo")
    if ($case.expect.needs_discard_log) { $repairArgs += '--discard-log' }
    & $chkdsk @repairArgs $img | Out-Null
    $ours = $LASTEXITCODE
    $after = Invoke-WindowsChkdsk $img "$($case.name).repaired"
    $mustBeClean = [bool]$case.expect.clean_after_repair
    # Our own repair must give the exit code that the manifest records, or a refused repair on a
    # case that Windows does not flag would pass.
    $oursOk = $ours -eq [int]$case.expect.repair_exit
    $ok = $oursOk -and ((-not $mustBeClean) -or ($after -eq 0))
    $rows.Add("| $($case.name) | $damaged | $ours | $after | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
    if (-not $oursOk) { $failures.Add("case $($case.name): ntfs-repair repair exit $ours, the manifest expects $($case.expect.repair_exit)") }
    elseif (-not $ok) { $failures.Add("case $($case.name): Windows chkdsk exit $after after our repair") }
    Remove-Item $img, "$img.undo" -ErrorAction SilentlyContinue
}

$summary = @(
    '## Windows chkdsk oracle', '',
    '| Image | chkdsk on damaged image | ntfs-repair repair | chkdsk after repair | Result |',
    '| --- | --- | --- | --- | --- |'
) + $rows
$summary | Out-File -FilePath (Join-Path $Work 'summary.txt') -Encoding utf8
if ($env:GITHUB_STEP_SUMMARY) { $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "::error::$_" }
    exit 1
}
Write-Host 'Windows chkdsk agrees with ntfs-repair on every fixture.'
