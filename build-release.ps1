[CmdletBinding()]
param(
    [string]$GoExe = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Decode-Codepoints {
    param([int[]]$Codes)
    return (-join ($Codes | ForEach-Object { [char]$_ }))
}

$nameSrc        = Decode-Codepoints @(0x6E90, 0x7801)
$nameClient     = Decode-Codepoints @(0x5BA2, 0x6237, 0x7248)
$nameUninstall  = (Decode-Codepoints @(0x4E00, 0x952E, 0x6E05, 0x7406, 0x5378, 0x8F7D)) + '.bat'
$nameOpenConfig = (Decode-Codepoints @(0x6253, 0x5F00, 0x7528, 0x6237, 0x914D, 0x7F6E)) + '.bat'
$nameAIDir      = 'AI' + (Decode-Codepoints @(0x63A5, 0x5165))
$nameAICard     = 'AI' + (Decode-Codepoints @(0x63A5, 0x5165, 0x901F, 0x67E5, 0x5361)) + '_' + (Decode-Codepoints @(0x7ED9)) + 'AI' + (Decode-Codepoints @(0x770B)) + '.md'

$devDir         = Split-Path -Parent $MyInvocation.MyCommand.Path
$releaseRoot    = Split-Path -Parent $devDir
$srcDir         = Join-Path $devDir $nameSrc
$winClientDir   = Join-Path $releaseRoot ('Windows' + $nameClient)
$linuxClientDir = Join-Path $releaseRoot ('Linux' + $nameClient)

if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
    throw "Source directory not found: $srcDir"
}

function Test-GoVersionOk {
    param([string]$Candidate)
    if (-not $Candidate -or -not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        return $false
    }
    try {
        $verOut = (& $Candidate env GOVERSION 2>$null | Out-String).Trim()
        if (-not $verOut) {
            $verOut = (& $Candidate version 2>$null | Out-String).Trim()
        }
        if ($verOut -match 'go(\d+)\.(\d+)') {
            $maj = [int]$Matches[1]
            $min = [int]$Matches[2]
            return ($maj -gt 1) -or ($maj -eq 1 -and $min -ge 25)
        }
    } catch {}
    return $false
}

function Resolve-GoExecutable {
    param([string]$Requested)
    if ($Requested) {
        $full = [IO.Path]::GetFullPath($Requested)
        if (-not (Test-GoVersionOk $full)) {
            throw "Provided -GoExe is missing or older than Go 1.25: $Requested"
        }
        return $full
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($cmdName in @('go.exe', 'go')) {
        $cmd = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) {
            [void]$candidates.Add($cmd.Source)
        }
    }
    if ($env:ASSIST_GO_EXE) {
        [void]$candidates.Add($env:ASSIST_GO_EXE)
    }
    if ($env:LOCALAPPDATA) {
        [void]$candidates.Add((Join-Path $env:LOCALAPPDATA 'Programs\Go\bin\go.exe'))
    }
    [void]$candidates.Add('C:\Program Files\Go\bin\go.exe')
    [void]$candidates.Add((Join-Path $devDir 'assist-local\toolchain\go\bin\go.exe'))

    foreach ($cand in $candidates) {
        if (Test-GoVersionOk $cand) {
            return [IO.Path]::GetFullPath($cand)
        }
    }
    throw 'Go 1.25+ executable not found in PATH or common directories. Pass -GoExe <path-to-go.exe>.'
}

function Get-FileSha256Hex {
    param([string]$FilePath)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $fs = [IO.File]::OpenRead($FilePath)
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Get-BytesSha256Hex {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Copy-FileSynced {
    param(
        [string]$Source,
        [string]$Destination
    )
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        throw "Missing sync source file: $Source"
    }
    $destParent = Split-Path -Parent $Destination
    if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $destParent | Out-Null
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
}

function Update-EmbeddedScript {
    param(
        [string]$ScriptPath,
        [string]$IdPattern,
        [string]$IdLine,
        [string[]]$PayloadLines,
        [string]$LineEnding,
        [string]$ExpectedSha
    )
    if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
        throw "Startup script not found: $ScriptPath"
    }

    $raw = [IO.File]::ReadAllText($ScriptPath, $utf8NoBom)
    $norm = $raw -replace "`r`n", "`n"
    if ($norm.Contains("`r")) {
        $norm = $norm -replace "`r", "`n"
    }

    $idMatches = [regex]::Matches($norm, $IdPattern)
    if ($idMatches.Count -ne 1) {
        throw "Expected exactly 1 source-id assignment in $ScriptPath, found $($idMatches.Count)"
    }
    $norm = [regex]::Replace($norm, $IdPattern, { param($m) $IdLine })

    $lines = $norm -split "`n"
    $beginIdx = -1
    $endIdx = -1
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -ceq '# __EMBEDDED_SRC_BEGIN__') {
            if ($beginIdx -ge 0) { throw "Duplicate # __EMBEDDED_SRC_BEGIN__ in $ScriptPath" }
            $beginIdx = $i
        } elseif ($lines[$i] -ceq '# __EMBEDDED_SRC_END__') {
            if ($endIdx -ge 0) { throw "Duplicate # __EMBEDDED_SRC_END__ in $ScriptPath" }
            $endIdx = $i
        }
    }
    if ($beginIdx -lt 0 -or $endIdx -le $beginIdx) {
        throw "Invalid embedded source markers in $ScriptPath (begin=$beginIdx, end=$endIdx)"
    }

    $head = @($lines[0..$beginIdx])
    $tail = @($lines[$endIdx..($lines.Length - 1)])
    $combined = New-Object System.Collections.Generic.List[string]
    foreach ($l in $head) { [void]$combined.Add($l) }
    foreach ($l in $PayloadLines) { [void]$combined.Add($l) }
    foreach ($l in $tail) { [void]$combined.Add($l) }

    while ($combined.Count -gt 0 -and $combined[$combined.Count - 1] -eq '') {
        $combined.RemoveAt($combined.Count - 1)
    }

    $outputText = ($combined.ToArray() -join $LineEnding) + $LineEnding
    [IO.File]::WriteAllText($ScriptPath, $outputText, $utf8NoBom)

    # Verify written file BOM, line endings, and round-trip decoded SHA-256
    $writtenBytes = [IO.File]::ReadAllBytes($ScriptPath)
    if ($writtenBytes.Length -ge 3 -and $writtenBytes[0] -eq 0xEF -and $writtenBytes[1] -eq 0xBB -and $writtenBytes[2] -eq 0xBF) {
        throw "UTF-8 BOM unexpectedly present in $ScriptPath"
    }
    $verifyText = $utf8NoBom.GetString($writtenBytes)
    if ($LineEnding -eq "`r`n") {
        if ([regex]::IsMatch($verifyText, "(?<!`r)`n")) {
            throw "Bare LF detected in CRLF file: $ScriptPath"
        }
    } else {
        if ($verifyText.Contains("`r")) {
            throw "CR detected in LF file: $ScriptPath"
        }
    }
    $sMark = '# __EMBEDDED_SRC_' + 'BEGIN__'
    $eMark = '# __EMBEDDED_SRC_' + 'END__'
    $si = $verifyText.LastIndexOf($sMark)
    $ei = $verifyText.LastIndexOf($eMark)
    $b64 = (($verifyText.Substring($si + $sMark.Length, $ei - $si - $sMark.Length) -split "`r?`n") |
        ForEach-Object { $_.TrimStart('# ').Trim() }) -join ''
    $decodedSha = Get-BytesSha256Hex ([Convert]::FromBase64String($b64))
    if ($decodedSha -cne $ExpectedSha) {
        throw "Embedded payload SHA-256 mismatch in ${ScriptPath}: $decodedSha != $ExpectedSha"
    }
}

$resolvedGo = Resolve-GoExecutable -Requested $GoExe
Write-Host "[1/5] Using Go: $resolvedGo"

$targets = @(
    @{ GOOS = 'windows'; GOARCH = 'amd64'; Pkg = '.';                  Out = 'bin\windows-amd64\remote-assist.exe' },
    @{ GOOS = 'windows'; GOARCH = 'arm64'; Pkg = '.';                  Out = 'bin\windows-arm64\remote-assist.exe' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; Pkg = '.';                  Out = 'bin\linux-amd64\remote-assist' },
    @{ GOOS = 'linux';   GOARCH = 'arm64'; Pkg = '.';                  Out = 'bin\linux-arm64\remote-assist' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; Pkg = './cmd/relay-server'; Out = 'bin\relay-server\linux-amd64\relay-server' },
    @{ GOOS = 'linux';   GOARCH = 'arm64'; Pkg = './cmd/relay-server'; Out = 'bin\relay-server\linux-arm64\relay-server' }
)

Write-Host "[2/5] Building 6 static binaries..."
$prevEnv = @{
    GOOS        = $env:GOOS
    GOARCH      = $env:GOARCH
    CGO_ENABLED = $env:CGO_ENABLED
    GOTOOLCHAIN = $env:GOTOOLCHAIN
    GOCACHE     = $env:GOCACHE
}
try {
    $env:CGO_ENABLED = '0'
    $env:GOTOOLCHAIN = 'local'
    if (-not $env:GOCACHE) {
        $env:GOCACHE = Join-Path $env:TEMP 'remote-assist-release-gocache'
    }

    Push-Location $srcDir
    try {
        foreach ($t in $targets) {
            $outPath = Join-Path $devDir $t.Out
            $outParent = Split-Path -Parent $outPath
            if (-not (Test-Path -LiteralPath $outParent -PathType Container)) {
                New-Item -ItemType Directory -Force -Path $outParent | Out-Null
            }
            $tmpOut = $outPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
            $env:GOOS = $t.GOOS
            $env:GOARCH = $t.GOARCH
            Write-Host ("  -> {0}/{1} : {2}" -f $t.GOOS, $t.GOARCH, $t.Out)
            & $resolvedGo build -buildvcs=false -trimpath -ldflags="-s -w" -o $tmpOut $t.Pkg
            if ($LASTEXITCODE -ne 0) {
                Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
                throw "go build failed for $($t.Out) (exit=$LASTEXITCODE)"
            }
            if (Test-Path -LiteralPath $outPath -PathType Leaf) {
                Remove-Item -LiteralPath $outPath -Force
            }
            Move-Item -LiteralPath $tmpOut -Destination $outPath -Force
        }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($k in $prevEnv.Keys) {
        if ($null -eq $prevEnv[$k]) {
            Remove-Item ("Env:" + $k) -ErrorAction SilentlyContinue
        } else {
            Set-Item ("Env:" + $k) $prevEnv[$k]
        }
    }
}

Write-Host "[3/5] Packing production source archive and embedding into startup scripts..."
$tarExe = Join-Path $env:SystemRoot 'System32\tar.exe'
if (-not (Test-Path -LiteralPath $tarExe -PathType Leaf)) {
    throw "Required Windows System32 tar.exe not found: $tarExe"
}

$tmpPrefix = 'ra-release-' + [Guid]::NewGuid().ToString('N')
$tmpList   = Join-Path ([IO.Path]::GetTempPath()) ($tmpPrefix + '-files.txt')
$tmpTgz    = Join-Path ([IO.Path]::GetTempPath()) ($tmpPrefix + '-src.tar.gz')

try {
    $srcPrefixLen = $srcDir.TrimEnd('\', '/').Length
    $prodFiles = [System.Collections.Generic.List[string]]::new()
    foreach ($item in (Get-ChildItem -LiteralPath $srcDir -Recurse -File)) {
        $rel = $item.FullName.Substring($srcPrefixLen).TrimStart('\', '/') -replace '\\', '/'
        if ($rel -match '(^|/)\.git(/|$)') { continue }
        if ($rel -eq 'go.mod' -or $rel -eq 'AI-PROMPT.md' -or ($item.Extension -ceq '.go' -and $item.Name -notlike '*_test.go')) {
            [void]$prodFiles.Add($rel)
        }
    }
    $sortedProd = $prodFiles.ToArray()
    [Array]::Sort($sortedProd, [StringComparer]::Ordinal)
    if ($sortedProd.Count -eq 0) {
        throw "No production source files found in $srcDir"
    }

    [IO.File]::WriteAllText($tmpList, (($sortedProd -join "`n") + "`n"), $utf8NoBom)
    Push-Location $srcDir
    try {
        & $tarExe -czf $tmpTgz -T $tmpList
        if ($LASTEXITCODE -ne 0) {
            throw "tar.exe failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    $tgzBytes = [IO.File]::ReadAllBytes($tmpTgz)
    $sourceSha = Get-BytesSha256Hex $tgzBytes
    $b64Text = [Convert]::ToBase64String($tgzBytes)
    $payloadLines = New-Object System.Collections.Generic.List[string]
    for ($offset = 0; $offset -lt $b64Text.Length; $offset += 76) {
        $len = [Math]::Min(76, $b64Text.Length - $offset)
        [void]$payloadLines.Add('# ' + $b64Text.Substring($offset, $len))
    }

    Write-Host ("  -> Packed {0} files ({1} bytes), SOURCE_SHA256={2}" -f $sortedProd.Count, $tgzBytes.Length, $sourceSha)

    $batPath = Join-Path $devDir 'assist-windows.bat'
    $shPath  = Join-Path $devDir 'assist-linux.sh'

    Update-EmbeddedScript `
        -ScriptPath $batPath `
        -IdPattern "(?m)^\`$embeddedSourceId\s*=\s*'[0-9a-fA-F]{64}'" `
        -IdLine ('$embeddedSourceId = ''' + $sourceSha + '''') `
        -PayloadLines $payloadLines.ToArray() `
        -LineEnding "`r`n" `
        -ExpectedSha $sourceSha

    Update-EmbeddedScript `
        -ScriptPath $shPath `
        -IdPattern "(?m)^EMBEDDED_SOURCE_ID='[0-9a-fA-F]{64}'" `
        -IdLine ("EMBEDDED_SOURCE_ID='" + $sourceSha + "'") `
        -PayloadLines $payloadLines.ToArray() `
        -LineEnding "`n" `
        -ExpectedSha $sourceSha
} finally {
    Remove-Item -LiteralPath $tmpList, $tmpTgz -Force -ErrorAction SilentlyContinue
}

Write-Host "[4/5] Syncing binaries and scripts to Windows & Linux client packages..."
Copy-FileSynced (Join-Path $devDir 'bin\windows-amd64\remote-assist.exe') (Join-Path $winClientDir 'bin\windows-amd64\remote-assist.exe')
Copy-FileSynced (Join-Path $devDir 'bin\windows-arm64\remote-assist.exe') (Join-Path $winClientDir 'bin\windows-arm64\remote-assist.exe')
Copy-FileSynced (Join-Path $devDir 'assist-windows.bat') (Join-Path $winClientDir 'assist-windows.bat')
Copy-FileSynced (Join-Path $devDir $nameUninstall) (Join-Path $winClientDir $nameUninstall)
if (Test-Path -LiteralPath (Join-Path $devDir $nameOpenConfig) -PathType Leaf) {
    Copy-FileSynced (Join-Path $devDir $nameOpenConfig) (Join-Path $winClientDir $nameOpenConfig)
}
$aiCardSrc = Join-Path (Join-Path $devDir $nameAIDir) $nameAICard
if (Test-Path -LiteralPath $aiCardSrc -PathType Leaf) {
    Copy-FileSynced $aiCardSrc (Join-Path $winClientDir $nameAICard)
    Copy-FileSynced $aiCardSrc (Join-Path $linuxClientDir $nameAICard)
}

Copy-FileSynced (Join-Path $devDir 'bin\linux-amd64\remote-assist') (Join-Path $linuxClientDir 'bin\linux-amd64\remote-assist')
Copy-FileSynced (Join-Path $devDir 'bin\linux-arm64\remote-assist') (Join-Path $linuxClientDir 'bin\linux-arm64\remote-assist')
Copy-FileSynced (Join-Path $devDir 'assist-linux.sh') (Join-Path $linuxClientDir 'assist-linux.sh')

Write-Host "[5/5] Generating SHA256SUMS.txt (UTF-8 without BOM)..."
$devPrefixLen = $devDir.TrimEnd('\', '/').Length
$sumEntries = New-Object System.Collections.Generic.List[object]
foreach ($item in (Get-ChildItem -LiteralPath $devDir -Recurse -File)) {
    $rel = $item.FullName.Substring($devPrefixLen).TrimStart('\', '/') -replace '\\', '/'
    if ($rel -ceq 'SHA256SUMS.txt') { continue }
    if ($rel -match '(^|/)\.git(/|$)') { continue }
    if ($rel -match '^assist-local(/|$)') { continue }
    if ($item.Name -like '*.tmp-*' -or $item.Name -eq '.DS_Store' -or $item.Name -eq 'Thumbs.db') { continue }
    $hash = Get-FileSha256Hex $item.FullName
    [void]$sumEntries.Add([PSCustomObject]@{ Rel = $rel; Line = "$hash  $rel" })
}

$orderedLines = $sumEntries | Sort-Object -Property Rel -CaseSensitive | ForEach-Object { $_.Line }
$shaSumsPath = Join-Path $devDir 'SHA256SUMS.txt'
[IO.File]::WriteAllText($shaSumsPath, (($orderedLines -join "`n") + "`n"), $utf8NoBom)

Write-Host ("Done! Generated {0} checksum entries at {1}" -f $orderedLines.Count, $shaSumsPath)
