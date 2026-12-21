#Requires -Version 7
<#
.SYNOPSIS
Compares ntfs-repair with Windows chkdsk on the image fixtures.

.DESCRIPTION
For each fixture, the script wraps the volume in a fixed VHD, mounts it read-only, and runs
"chkdsk X:" (read-only check). It checks these things:
  1. Windows chkdsk finds no problem on every base image with 512-byte sectors. (A fixed VHD has
     512-byte sectors, so Windows does not mount a volume with 4096-byte sectors from it.)
  2. On each damaged case, read-only chkdsk gives the exit code that chkdsk-expected.json records.
     Read-only chkdsk stops at the first error, so this shows only that Windows finds an error.
  3. After "ntfs-repair repair", read-only chkdsk and "chkdsk /f" on a writable copy find no
     problem. For the kinds in fix_damaged, "chkdsk /f" on a writable copy of the damaged image is
     in the logs, for comparison.
  4. Volumes that Windows formats and fills (Format-Volume, 8.3 names on and off, hard links,
     alternate data streams, compressed and sparse files, reparse points, object IDs, files with
     an $ATTRIBUTE_LIST, a USN journal, quotas, ACLs, EFS). Each fill step must work, and
     "ntfs-fixture attr-lists" must show an $ATTRIBUTE_LIST on the files that need one: Windows chkdsk, "ntfs-repair check" on
     the VHD and "ntfs-repair check" on the mounted volume (\\.\X:) must all find no problem.
  5. Each kind of damage on windows-4k (after it gets the tree of populate()): Windows chkdsk gives
     the exit code in chkdsk-expected.json, "check" and "repair" give the exit codes of the same
     damage on fmt-4k-tree, and Windows chkdsk finds no problem after our repair when that case is
     clean after the repair.
Items 3 and 4 are the important ones: they show that our repairs give volumes that Windows
accepts, and that "check" accepts the volumes that Windows makes.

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

# Mounts a VHD and gives the drive letter of its volume.
function Mount-Vhd([string] $Vhd, [switch] $Writable) {
    $access = if ($Writable) { 'ReadWrite' } else { 'ReadOnly' }
    $disk = Mount-DiskImage -ImagePath $Vhd -Access $access -PassThru | Get-Disk
    if ($Writable) {
        if ($disk.IsOffline) { $disk | Set-Disk -IsOffline $false | Out-Null }
        if ($disk.IsReadOnly) { $disk | Set-Disk -IsReadOnly $false | Out-Null }
    }
    $volume = $null
    for ($i = 0; $i -lt 20 -and -not $volume; $i++) {
        $volume = $disk | Get-Partition | Get-Volume | Where-Object DriveLetter
        if (-not $volume) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $volume) {
        $part = $disk | Get-Partition | Select-Object -First 1
        $part | Add-PartitionAccessPath -AssignDriveLetter | Out-Null
        $volume = $part | Get-Volume
    }
    return "$($volume.DriveLetter):"
}

# Runs Windows chkdsk on the volume in a VHD. Without -Fix, the VHD is mounted read-only and
# chkdsk only reads. With -Fix, the VHD is mounted writable and "chkdsk /f /x" corrects it.
function Invoke-ChkdskOnVhd([string] $Vhd, [string] $Name, [switch] $Fix) {
    $letter = Mount-Vhd $Vhd -Writable:$Fix
    try {
        $log = Join-Path $Work "$Name.txt"
        # "N" answers a question about a check at the next restart, so that chkdsk cannot wait.
        if ($Fix) { 'N' | & chkdsk.exe $letter /f /x *> $log } else { & chkdsk.exe $letter *> $log }
        return $LASTEXITCODE
    } finally {
        Dismount-DiskImage -ImagePath $Vhd | Out-Null
    }
}

function Invoke-WindowsChkdsk([string] $Image, [string] $Name, [switch] $Fix) {
    $vhd = Join-Path $Work "$Name.vhd"
    & $fixture to-vhd $Image $vhd | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "to-vhd failed for $Name" }
    try {
        return Invoke-ChkdskOnVhd $vhd $Name -Fix:$Fix
    } finally {
        Remove-Item $vhd -Force
    }
}

# Makes the tree of populate() (tests/support/support.cpp) with Windows, so that "ntfs-fixture
# corrupt" can damage the volume.
function Add-TestTree([string] $Letter) {
    $root = "$Letter\"
    $docs = New-Item -ItemType Directory -Path (Join-Path $root 'docs')
    Set-Content -Path (Join-Path $docs 'readme.txt') -Value 'ntfs-repair test volume'
    $rng = [System.Random]::new(3)
    foreach ($f in @(@{ Name = 'big.bin'; Size = 200KB }, @{ Name = 'other.bin'; Size = 40KB })) {
        $b = [byte[]]::new($f.Size)
        $rng.NextBytes($b)
        [System.IO.File]::WriteAllBytes((Join-Path $docs $f.Name), $b)
    }
    Set-Content -Path (Join-Path $docs 'notes.txt') -Value 'notes'
    $many = New-Item -ItemType Directory -Path (Join-Path $root 'many')
    foreach ($i in 0..299) {
        $b = [byte[]]::new(20 + ($i % 7) * 30)
        [System.IO.File]::WriteAllBytes((Join-Path $many ('file-{0:D4}.txt' -f $i)), $b)
    }
    $deep = Join-Path $root 'deep'
    foreach ($n in 'a', 'b', 'c', 'd', 'e', 'f', 'g') { $deep = Join-Path $deep $n }
    New-Item -ItemType Directory -Path $deep | Out-Null
    Set-Content -Path (Join-Path $deep 'leaf.txt') -Value 'leaf'
    New-Item -ItemType Directory -Path (Join-Path $root 'empty-dir') | Out-Null
}

# Puts data on a volume as Windows writes it. Each step must work: a step that fails (an exception
# or a native command with a nonzero exit code) is a failure of the job, unless chkdsk-expected.json
# lists it in fill_may_fail. Then a change of the runner image cannot remove coverage without notice.
function Add-WindowsData([string] $Letter, [string] $Log, [string] $Name) {
    $root = "$Letter\"
    function Step([string] $What, [scriptblock] $Do) {
        $global:LASTEXITCODE = 0
        $problem = $null
        try {
            $out = & $Do 2>&1 | Out-String
            $code = $LASTEXITCODE
            "== $What (exit $code)`n$out" | Out-File -FilePath $Log -Append -Encoding utf8
            if ($code -ne 0) { $problem = "exit $code" }
        } catch {
            "== $What failed: $_" | Out-File -FilePath $Log -Append -Encoding utf8
            $problem = "$_"
        }
        if ($problem -and $expected.fill_may_fail -notcontains "$($Name): $What") {
            $failures.Add("$($Name): the fill step '$What' failed ($problem)")
        }
    }
    # 8.3 names on: Windows gives a long name a Win32 name and a DOS name.
    Step '8.3 names on' { fsutil 8dot3name set $Letter 0 }
    $short = New-Item -ItemType Directory -Path (Join-Path $root 'Short Names')
    foreach ($n in 'readme.txt', 'MixedCase.Txt', 'Long File Name Number One.txt', 'a.b.c.d.txt', 'name;with=signs.txt',
                   "$([char]0x00DC)nic$([char]0x00F6)de name.txt") {
        Set-Content -Path (Join-Path $short $n) -Value $n
    }
    $many = New-Item -ItemType Directory -Path (Join-Path $root 'long names')
    foreach ($i in 1..400) { Set-Content -Path (Join-Path $many "file with a long name $i.txt") -Value $i }
    # Free records and holes in the index.
    foreach ($i in 1..400) { if ($i % 3 -eq 0) { Remove-Item (Join-Path $many "file with a long name $i.txt") } }
    $strip = New-Item -ItemType Directory -Path (Join-Path $root 'stripped')
    foreach ($i in 1..20) { Set-Content -Path (Join-Path $strip "stripped long name $i.txt") -Value $i }
    Step 'strip the 8.3 names' { 'Y' | fsutil 8dot3name strip /f /s $strip.FullName }
    $deep = $root
    foreach ($i in 1..12) { $deep = (New-Item -ItemType Directory -Path (Join-Path $deep "level $i")).FullName }
    Set-Content -Path (Join-Path $deep 'deep.txt') -Value 'deep'
    # 8.3 names off: Windows gives new names no DOS name.
    Step '8.3 names off' { fsutil 8dot3name set $Letter 1 }
    $long = New-Item -ItemType Directory -Path (Join-Path $root 'no short names')
    foreach ($n in 'Another Long Name.txt', 'x.txt', 'UPPER.TXT', 'two.dots.in.name.txt') {
        Set-Content -Path (Join-Path $long $n) -Value $n
    }
    $first = Join-Path $short 'readme.txt'
    Step 'hard link' { New-Item -ItemType HardLink -Path (Join-Path $long 'hard link to readme.txt') -Target $first }
    Step 'alternate data stream' { Set-Content -Path $first -Stream 'extra' -Value 'stream data' }
    $big = Join-Path $long 'big.bin'
    $bytes = [byte[]]::new(3MB)
    [System.Random]::new(1).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($big, $bytes)
    $text = Join-Path $long 'compressed.txt'
    Set-Content -Path $text -Value ('compressible text ' * 100000)
    Step 'compressed file' { compact.exe /c /q $text }
    $sparse = Join-Path $long 'sparse.bin'
    Step 'sparse file' {
        fsutil file createnew $sparse 8388608
        fsutil sparse setflag $sparse
        fsutil sparse setrange $sparse 0 8388608
    }
    Step 'object id' { fsutil objectid create $first }
    Step 'junction' { New-Item -ItemType Junction -Path (Join-Path $root 'junction') -Target $long.FullName }
    Step 'symbolic link' { New-Item -ItemType SymbolicLink -Path (Join-Path $root 'symlink.txt') -Target $first }
    $cs = New-Item -ItemType Directory -Path (Join-Path $root 'case sensitive')
    Step 'case-sensitive directory' {
        fsutil file setCaseSensitiveInfo $cs.FullName enable
        if ($LASTEXITCODE -eq 0) {
            Set-Content -Path (Join-Path $cs 'name.txt') -Value 'lower'
            Set-Content -Path (Join-Path $cs 'NAME.txt') -Value 'upper'
        }
    }
    # Many names and many streams do not fit in one record, so the files get an $ATTRIBUTE_LIST.
    $links = New-Item -ItemType Directory -Path (Join-Path $root 'links')
    $target = Join-Path $links 'many links.txt'
    Set-Content -Path $target -Value 'target'
    Step 'hard links' {
        foreach ($i in 1..150) { New-Item -ItemType HardLink -Path (Join-Path $links "link number $i.txt") -Target $target | Out-Null }
    }
    $streams = Join-Path $links 'many streams.txt'
    Set-Content -Path $streams -Value 'streams'
    Step 'streams' { foreach ($i in 1..120) { Set-Content -Path $streams -Stream "stream number $i" -Value $i } }
    # Holes in the free space: a file written after this has many runs, and an $ATTRIBUTE_LIST.
    # Windows puts a file in a large free area when it can, so first fill the free space with
    # large files. Then only the holes are free. The large files are deleted at the end.
    $drive = [System.IO.DriveInfo]::new($Letter)
    $filler = New-Item -ItemType Directory -Path (Join-Path $root 'filler')
    $holes = New-Item -ItemType Directory -Path (Join-Path $root 'holes')
    $mib = [byte[]]::new(1MB)
    $chunk = [byte[]]::new(8192)
    $n = 0
    $free = @("free at the start: $($drive.AvailableFreeSpace)")
    try {
        while ($drive.AvailableFreeSpace -gt 8MB) {
            [System.IO.File]::WriteAllBytes((Join-Path $filler "filler $n.bin"), $mib)
            $n++
        }
        $free += "$n large files, free after them: $($drive.AvailableFreeSpace)"
        $n = 0
        while ($drive.AvailableFreeSpace -gt 64KB) {
            [System.IO.File]::WriteAllBytes((Join-Path $holes "hole $n.bin"), $chunk)
            $n++
        }
    } catch {
        # The volume is full. This is the aim.
        "== the volume is full: $_" | Out-File -FilePath $Log -Append -Encoding utf8
    }
    $zone = $drive.AvailableFreeSpace
    Get-ChildItem $holes -Filter 'hole *.bin' | Where-Object { [int]($_.BaseName -replace '\D', '') % 2 -eq 0 } | Remove-Item
    $fragPath = Join-Path $holes 'fragmented.bin'
    # Windows frees the clusters of a deleted file a short time later. Wait for them. The rest of
    # the free space is the $MFT zone, and the file must be larger than it, so that it uses the holes.
    for ($wait = 0; $wait -lt 60 -and $drive.AvailableFreeSpace -lt $zone + 1MB; $wait++) { Start-Sleep -Milliseconds 500 }
    $free += "$n small files, free after them: $zone"
    $free += "free after the deletion of every second small file: $($drive.AvailableFreeSpace)"
    $free -join "`n" | Out-File -FilePath $Log -Append -Encoding utf8
    $frag = [byte[]]::new([int]($drive.AvailableFreeSpace * 0.8))
    [System.Random]::new(2).NextBytes($frag)
    [System.IO.File]::WriteAllBytes($fragPath, $frag)
    Remove-Item $filler -Recurse
    Step 'fragments of fragmented.bin' {
        $extents = @(fsutil file queryextents $fragPath | Where-Object { $_ -match '^VCN' }).Count
        "$extents extents, $($frag.Length) bytes"
        if ($extents -le 100) { throw "fragmented.bin has only $extents extents; it must have more than 100" }
    }
    Step 'USN journal' { fsutil usn createjournal m=1048576 a=131072 $Letter }
    Step 'quotas' { fsutil quota track $Letter }
    Step 'ACL' { icacls $first /grant 'Users:(M)' }
    Step 'ACL on a directory' { icacls $links.FullName /grant 'Users:(OI)(CI)(RX)' /T }
    Step 'EFS' { cipher.exe /e /a (Join-Path $long 'x.txt') }
}

# Makes a fixed VHD with one partition, formats it with Format-Volume and fills it.
function New-WindowsVolume([string] $Name, [int] $SizeMiB, [int] $ClusterSize) {
    $raw = Join-Path $Work "$Name.raw"
    $vhd = Join-Path $Work "$Name.vhd"
    $stream = [System.IO.File]::Create($raw)
    try { $stream.SetLength([int64] $SizeMiB * 1MB) } finally { $stream.Dispose() }
    # to-vhd gives a disk with an MBR and one partition. The partition holds only zeros (RAW).
    & $fixture to-vhd $raw $vhd | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "to-vhd failed for $Name" }
    Remove-Item $raw
    $disk = Mount-DiskImage -ImagePath $vhd -Access ReadWrite -PassThru | Get-Disk
    try {
        if ($disk.IsOffline) { $disk | Set-Disk -IsOffline $false | Out-Null }
        if ($disk.IsReadOnly) { $disk | Set-Disk -IsReadOnly $false | Out-Null }
        $part = $disk | Get-Partition | Select-Object -First 1
        $part | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'ORACLE' -AllocationUnitSize $ClusterSize `
            -Confirm:$false -Force | Out-Null
        $part = $disk | Get-Partition | Select-Object -First 1
        if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) {
            $part | Add-PartitionAccessPath -AssignDriveLetter | Out-Null
            $part = $disk | Get-Partition | Select-Object -First 1
        }
        Add-TestTree "$($part.DriveLetter):" | Out-Null
        Add-WindowsData "$($part.DriveLetter):" (Join-Path $Work "$Name.fill.txt") $Name | Out-Null
    } finally {
        Dismount-DiskImage -ImagePath $vhd | Out-Null
    }
    return $vhd
}

$manifest = Get-Content (Join-Path $Fixtures 'manifest.json') -Raw | ConvertFrom-Json
# The exit code of read-only chkdsk on each kind of damage (the part of the case name after "--").
$expected = Get-Content (Join-Path $PSScriptRoot 'chkdsk-expected.json') -Raw | ConvertFrom-Json -AsHashtable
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
        $rows.Add("| $($base.name) | base | | | | | skip ($sector-byte sectors: a fixed VHD has 512-byte sectors) |")
        Remove-Item $img
        continue
    }
    $code = Invoke-WindowsChkdsk $img $base.name
    # A base without expect_clean must check clean, as in tests/unit/test_fixtures.cpp.
    $expectClean = if ($null -eq $base.expect_clean) { $true } else { [bool]$base.expect_clean }
    $ok = ($code -eq 0) -eq $expectClean
    $rows.Add("| $($base.name) | base: $code | | | | | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
    if (-not $ok) { $failures.Add("base $($base.name): chkdsk exit $code") }
    Remove-Item $img
}

# Applies each kind of damage to a volume that Windows made. Windows chkdsk must give the exit code
# of chkdsk-expected.json. "check" and "repair" must give the exit codes of the same kind of damage
# on fmt-4k-tree in the manifest. After our repair, Windows chkdsk must find no problem when that
# case is clean after the repair. A kind that needs the layout of our formatter (for example free
# clusters of zeros) cannot be applied. chkdsk-expected.json lists these kinds in windows_skip. Any
# other kind that cannot be applied is a failure, and so is a listed kind that applies.
function Test-WindowsDamage([string] $Vhd, [string] $Name) {
    $img = Join-Path $Work "$Name.img"
    & $fixture from-vhd $Vhd $img | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "from-vhd failed for $Name" }
    $kinds = @(& $fixture kinds | ForEach-Object { ($_ -split '\s+', 2)[0] } | Where-Object { $_ })
    if ($LASTEXITCODE -ne 0 -or $kinds.Count -eq 0) { throw "ntfs-fixture kinds gave no kinds (exit $LASTEXITCODE)" }
    foreach ($kind in $kinds) {
        $case = "$Name--$kind"
        $dimg = Join-Path $Work "$case.img"
        & $fixture corrupt $img $dimg $kind *> (Join-Path $Work "$case.corrupt.txt")
        $applied = $LASTEXITCODE -eq 0
        $maySkip = $expected.windows_skip -contains $kind
        if (-not $applied) {
            $rows.Add("| $case | | | | | | $(if ($maySkip) { 'skip (ntfs-fixture corrupt cannot apply it)' } else { 'FAIL' }) |")
            if (-not $maySkip) { $failures.Add("case $($case): ntfs-fixture corrupt cannot apply this kind, and windows_skip does not list it") }
            continue
        }
        if ($maySkip) { $failures.Add("case $($case): this kind now applies; remove it from windows_skip in chkdsk-expected.json") }
        $damaged = Invoke-WindowsChkdsk $dimg "$case.damaged"
        & $chkdsk check --no-progress --verbose $dimg *> (Join-Path $Work "$case.check.txt")
        $found = $LASTEXITCODE
        $repairArgs = @('repair', '--yes', '--no-progress', '--allow-data-loss', '--undo-file', "$dimg.undo")
        if ($kind -eq 'logfile-unclean') { $repairArgs += '--discard-log' }
        & $chkdsk @repairArgs $dimg *> (Join-Path $Work "$case.repair.txt")
        $ours = $LASTEXITCODE
        $after = Invoke-WindowsChkdsk $dimg "$case.repaired"
        $afterFix = Invoke-WindowsChkdsk $dimg "$case.repaired-fix" -Fix
        $reference = $manifest.cases | Where-Object name -eq "fmt-4k-tree--$kind" | Select-Object -First 1
        $mustBeClean = $reference -and [bool]$reference.expect.clean_after_repair
        $wantDamaged = $expected.damaged_exit[$kind]
        $damagedOk = $null -ne $wantDamaged -and $damaged -eq [int]$wantDamaged
        $foundOk = $reference -and $found -eq [int]$reference.expect.check_exit -and $ours -eq [int]$reference.expect.repair_exit
        $cleanOk = (-not $mustBeClean) -or ($after -eq 0 -and $afterFix -eq 0)
        $ok = $damagedOk -and $foundOk -and $cleanOk
        $rows.Add("| $case | $damaged | check: $found | $ours | $after | $afterFix | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
        if (-not $damagedOk) { $failures.Add("case $($case): Windows chkdsk exit $damaged on the damaged image, chkdsk-expected.json gives $wantDamaged") }
        if (-not $foundOk) { $failures.Add("case $($case): ntfs-repair check exit $found and repair exit $ours, fmt-4k-tree--$kind expects $($reference.expect.check_exit) and $($reference.expect.repair_exit)") }
        if (-not $cleanOk) { $failures.Add("case $($case): Windows chkdsk exit $after (read-only) and $afterFix (/f) after our repair (exit $ours)") }
        Remove-Item $dimg, "$dimg.undo" -ErrorAction SilentlyContinue
    }
    Remove-Item $img
}

foreach ($spec in @(@{ Name = 'windows-4k'; Size = 96; Cluster = 4096; Damage = $true; Lists = @('many links.txt', 'many streams.txt', 'fragmented.bin') },
                     @{ Name = 'windows-1k'; Size = 64; Cluster = 1024; Damage = $false; Lists = @('many links.txt', 'many streams.txt', 'fragmented.bin') })) {
    $name = $spec.Name
    $vhd = New-WindowsVolume $name $spec.Size $spec.Cluster
    $windows = Invoke-ChkdskOnVhd $vhd $name
    # The VHD is a raw disk image with a footer, so "check" reads it with --partition 1.
    & $chkdsk check --no-progress --verbose --partition 1 $vhd *> (Join-Path $Work "$name.check.txt")
    $ours = $LASTEXITCODE
    # The same check on the mounted volume, through the Windows volume path \\.\X:.
    $letter = Mount-Vhd $vhd
    try {
        & $chkdsk check --no-progress --verbose "\\.\$letter" *> (Join-Path $Work "$name.check-live.txt")
        $live = $LASTEXITCODE
    } finally {
        Dismount-DiskImage -ImagePath $vhd | Out-Null
    }
    # Prove that the fill made files with an $ATTRIBUTE_LIST: many names, many streams, many runs.
    $alImg = Join-Path $Work "$name.alist.img"
    & $fixture from-vhd $vhd $alImg | Out-Null
    $lists = @(& $fixture attr-lists $alImg)
    $lists | Out-File -FilePath (Join-Path $Work "$name.attr-lists.txt") -Encoding utf8
    Remove-Item $alImg
    foreach ($want in $spec.Lists) {
        if (-not ($lists | Where-Object { $_.Contains($want) })) {
            $failures.Add("$($name): $want has no `$ATTRIBUTE_LIST")
        }
    }
    $ok = $windows -eq 0 -and $ours -eq 0 -and $live -eq 0
    $rows.Add("| $name | made by Windows: $windows | | check: $ours, on \\.\X: $live | | | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
    if ($windows -ne 0) { $failures.Add("$($name): Windows chkdsk exit $windows on a volume that Windows made") }
    if ($ours -ne 0) { $failures.Add("$($name): ntfs-repair check exit $ours on a volume that Windows made") }
    if ($live -ne 0) { $failures.Add("$($name): ntfs-repair check exit $live on the mounted volume \\.\$letter") }
    # Keep a volume that fails for the artifact.
    if (-not $ok) { continue }
    if ($spec.Damage) { Test-WindowsDamage $vhd $name }
    Remove-Item $vhd
}

foreach ($case in $manifest.cases) {
    $img = Join-Path $Work "$($case.name).img"
    & $fixture materialize $Fixtures $case.name $img
    if ($LASTEXITCODE -ne 0) { throw "materialize failed for $($case.name)" }
    $damaged = Invoke-WindowsChkdsk $img "$($case.name).damaged"
    # The full view of Windows: "chkdsk /f" on a writable copy of the damaged image (the VHD is a
    # copy). Read-only chkdsk stops at the first error. This result is only for the logs and the
    # summary. Do it only for the kinds in fix_damaged: when Windows mounts a damaged volume with
    # write access, the mount itself can stop (mft-bitmap-hole did) or repair the volume.
    $damagedFix = ''
    if ($expected.fix_damaged -contains ($case.name -split '--', 2)[1]) {
        $damagedFix = Invoke-WindowsChkdsk $img "$($case.name).damaged-fix" -Fix
    }

    $repairArgs = @('repair', '--yes', '--quiet', '--no-progress', '--allow-data-loss', '--undo-file', "$img.undo")
    if ($case.expect.needs_discard_log) { $repairArgs += '--discard-log' }
    & $chkdsk @repairArgs $img | Out-Null
    $ours = $LASTEXITCODE
    $after = Invoke-WindowsChkdsk $img "$($case.name).repaired"
    $afterFix = Invoke-WindowsChkdsk $img "$($case.name).repaired-fix" -Fix
    $mustBeClean = [bool]$case.expect.clean_after_repair
    $kind = ($case.name -split '--', 2)[1]
    $wantDamaged = $expected.damaged_exit[$kind]
    $damagedOk = $null -ne $wantDamaged -and $damaged -eq [int]$wantDamaged
    # Our own repair must give the exit code that the manifest records, or a refused repair on a
    # case that Windows does not flag would pass.
    $oursOk = $ours -eq [int]$case.expect.repair_exit
    $cleanOk = (-not $mustBeClean) -or ($after -eq 0 -and $afterFix -eq 0)
    $ok = $damagedOk -and $oursOk -and $cleanOk
    $rows.Add("| $($case.name) | $damaged | $damagedFix | $ours | $after | $afterFix | $(if ($ok) { 'ok' } else { 'FAIL' }) |")
    if (-not $damagedOk) {
        $failures.Add("case $($case.name): Windows chkdsk exit $damaged on the damaged image, chkdsk-expected.json gives $(if ($null -eq $wantDamaged) { 'nothing' } else { $wantDamaged })")
    }
    if (-not $oursOk) { $failures.Add("case $($case.name): ntfs-repair repair exit $ours, the manifest expects $($case.expect.repair_exit)") }
    elseif (-not $cleanOk) { $failures.Add("case $($case.name): Windows chkdsk exit $after (read-only) and $afterFix (/f) after our repair") }
    Remove-Item $img, "$img.undo" -ErrorAction SilentlyContinue
}

$summary = @(
    '## Windows chkdsk oracle', '',
    '| Image | chkdsk on damaged image | chkdsk /f on damaged copy, or ntfs-repair check | ntfs-repair repair | chkdsk after repair | chkdsk /f after repair | Result |',
    '| --- | --- | --- | --- | --- | --- | --- |'
) + $rows
$summary | Out-File -FilePath (Join-Path $Work 'summary.txt') -Encoding utf8
if ($env:GITHUB_STEP_SUMMARY) { $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "::error::$_" }
    exit 1
}
Write-Host 'Windows chkdsk agrees with ntfs-repair on every fixture and on the volumes that Windows made.'
