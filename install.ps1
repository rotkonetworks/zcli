param(
    [string]$Version = $env:ZCLI_VERSION,
    [string]$InstallDir = $env:ZCLI_INSTALL_DIR,
    [string[]]$Bins = @('zcli', 'zclid'),
    [switch]$NoVerify
)

$ErrorActionPreference = 'Stop'
$Repo = 'rotkonetworks/zcli'
$Target = 'x86_64-pc-windows-msvc'

if ($env:ZCLI_BINS -and -not $PSBoundParameters.ContainsKey('Bins')) {
    $Bins = $env:ZCLI_BINS -split '[,\s]+' | Where-Object { $_ }
}

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA 'zcli\bin'
}

if (-not $Version) {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'zcli-installer' }
    $Version = $release.tag_name
}
if (-not $Version) {
    throw "Failed to resolve latest release version for $Repo"
}
if (-not $Version.StartsWith('v')) {
    $Version = "v$Version"
}

$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zcli-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $Checksums = @{}
    if (-not $NoVerify) {
        Write-Host "fetching checksums for $Version..."
        $SumsPath = Join-Path $TmpDir 'sha256sums.txt'
        Invoke-WebRequest -Uri "$BaseUrl/sha256sums.txt" -OutFile $SumsPath -UseBasicParsing
        foreach ($line in Get-Content $SumsPath) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\S+)$') {
                $Checksums[$matches[2]] = $matches[1].ToLowerInvariant()
            }
        }
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    foreach ($bin in $Bins) {
        $Archive = "$bin-$Version-$Target.zip"
        $ArchivePath = Join-Path $TmpDir $Archive
        $Url = "$BaseUrl/$Archive"
        Write-Host "downloading $bin $Version ($Target)..."
        Invoke-WebRequest -Uri $Url -OutFile $ArchivePath -UseBasicParsing

        if (-not $NoVerify) {
            if (-not $Checksums.ContainsKey($Archive)) {
                throw "Checksum not found for $Archive in sha256sums.txt"
            }
            $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
            $Expected = $Checksums[$Archive]
            if ($Actual -ne $Expected) {
                throw "SHA-256 mismatch for ${Archive}: expected $Expected, got $Actual"
            }
            Write-Host "verified sha256 for $Archive"
        }

        $ExtractDir = Join-Path $TmpDir "extract-$bin"
        Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

        $Src = Join-Path $ExtractDir "$bin-$Version-$Target\$bin.exe"
        if (-not (Test-Path $Src)) {
            throw "Expected binary not found in archive: $Src"
        }

        $Dest = Join-Path $InstallDir "$bin.exe"
        Copy-Item -Path $Src -Destination $Dest -Force
        Write-Host "installed $Dest"
    }

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $UserPath) { $UserPath = '' }
    $PathEntries = $UserPath -split ';' | Where-Object { $_ }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = (@($InstallDir) + $PathEntries) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "added $InstallDir to your user PATH (restart your terminal if needed)"
    }

    $ZcliExe = Join-Path $InstallDir 'zcli.exe'
    if (Test-Path $ZcliExe) {
        $ver = & $ZcliExe --version
        if ($ver) { Write-Host "ready: $ver" }
    }
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force
    }
}
