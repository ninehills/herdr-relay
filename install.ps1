& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $Repo = 'ninehills/herdr-relay'
    $BinName = 'herdr-relay.exe'
    $Target = 'x86_64-pc-windows-msvc'

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # Managed automatically on PowerShell 7+ / .NET Core.
    }

    function Assert-SupportedArchitecture {
        if (-not [Environment]::Is64BitOperatingSystem) {
            throw "Unsupported architecture: 32-bit Windows is not supported (only $Target is available)."
        }

        $osArch = $null
        try {
            $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        } catch {
            $osArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        }

        if ($osArch -notin @('X64', 'AMD64')) {
            throw "Unsupported architecture: '$osArch' (only $Target is supported)."
        }
    }

    function Resolve-Version {
        if (-not [string]::IsNullOrWhiteSpace($env:HERDR_RELAY_VERSION)) {
            $v = $env:HERDR_RELAY_VERSION.Trim()
            if (-not $v.StartsWith('v', [System.StringComparison]::Ordinal)) {
                $v = "v$v"
            }
            if ($v -cnotmatch '^v[0-9A-Za-z._+-]+$') {
                throw "Invalid HERDR_RELAY_VERSION: '$($env:HERDR_RELAY_VERSION)'."
            }
            return $v
        }

        $latestUrl = "https://github.com/$Repo/releases/latest"
        $resolvedUrl = $null
        try {
            $req = [System.Net.WebRequest]::CreateHttp($latestUrl)
            $req.Method = 'HEAD'
            $req.AllowAutoRedirect = $true
            $req.UserAgent = 'herdr-relay-installer'
            $resp = $req.GetResponse()
            try {
                $resolvedUrl = $resp.ResponseUri.AbsoluteUri
            } finally {
                $resp.Close()
            }
        } catch {
            $resolvedUrl = $null
        }

        if ($resolvedUrl -and ($resolvedUrl -cmatch '/releases/tag/(v[0-9A-Za-z._+-]+)(?:[/?#].*)?$')) {
            return $Matches[1]
        }

        $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
        $headers = @{
            'User-Agent' = 'herdr-relay-installer'
            'Accept'     = 'application/vnd.github+json'
        }
        $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
        $tag = $release.tag_name
        if ([string]::IsNullOrWhiteSpace($tag) -or ($tag -cnotmatch '^v[0-9A-Za-z._+-]+$')) {
            throw "Could not resolve latest release tag for $Repo."
        }
        return $tag
    }

    function Assert-Checksum {
        param(
            [Parameter(Mandatory = $true)][string]$FilePath,
            [Parameter(Mandatory = $true)][string]$ArchiveName,
            [Parameter(Mandatory = $true)][string]$ChecksumsPath
        )

        $expectedHash = $null
        foreach ($line in (Get-Content -LiteralPath $ChecksumsPath)) {
            $trimmed = $line.Trim()
            if ([string]::IsNullOrEmpty($trimmed)) {
                continue
            }
            if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                $fileName = $Matches[2].Trim()
                if ($fileName -ceq $ArchiveName) {
                    $expectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }

        if (-not $expectedHash) {
            throw "Checksum entry for '$ArchiveName' not found in SHA256SUMS.txt."
        }

        $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for '$ArchiveName' (expected $expectedHash, got $actualHash)."
        }
    }

    function Add-ToUserPath {
        param(
            [Parameter(Mandatory = $true)][string]$Dir
        )

        $normalizedDir = $Dir.TrimEnd('\', '/')

        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $entries = @($userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        $inUserPath = $false
        foreach ($entry in $entries) {
            if ($entry.TrimEnd('\', '/') -ieq $normalizedDir) {
                $inUserPath = $true
                break
            }
        }

        if (-not $inUserPath) {
            $newUserPath = if ($entries.Count -gt 0) { ($entries + $Dir) -join ';' } else { $Dir }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            Write-Host "Added '$Dir' to your User PATH (open a new terminal if needed)."
        }

        $procEntries = @()
        if (-not [string]::IsNullOrWhiteSpace($env:Path)) {
            $procEntries = @($env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        $inProcPath = $false
        foreach ($entry in $procEntries) {
            if ($entry.TrimEnd('\', '/') -ieq $normalizedDir) {
                $inProcPath = $true
                break
            }
        }

        if (-not $inProcPath) {
            $env:Path = if ($procEntries.Count -gt 0) { "$Dir;$env:Path" } else { $Dir }
        }
    }

    Assert-SupportedArchitecture

    $version = Resolve-Version

    if (-not [string]::IsNullOrWhiteSpace($env:HERDR_RELAY_INSTALL_DIR)) {
        $installDir = $env:HERDR_RELAY_INSTALL_DIR.Trim()
    } else {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            throw 'LOCALAPPDATA is not set; set HERDR_RELAY_INSTALL_DIR explicitly.'
        }
        $installDir = Join-Path $env:LOCALAPPDATA 'Programs\herdr-relay'
    }

    $stage = "herdr-relay-$version-$Target"
    $archive = "$stage.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$version"

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("herdr-relay-install-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

    try {
        Write-Host "Installing herdr-relay $version ($Target)..."

        $archivePath = Join-Path $tempDir $archive
        $checksumsPath = Join-Path $tempDir 'SHA256SUMS.txt'

        Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$archive" -OutFile $archivePath
        Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $checksumsPath

        Assert-Checksum -FilePath $archivePath -ArchiveName $archive -ChecksumsPath $checksumsPath

        $extractDir = Join-Path $tempDir 'extract'
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

        $binSrc = Join-Path (Join-Path $extractDir $stage) $BinName
        if (-not (Test-Path -LiteralPath $binSrc -PathType Leaf)) {
            throw "Expected binary '$stage\$BinName' not found in archive."
        }

        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        $destPath = Join-Path $installDir $BinName
        $tmpBin = Join-Path $installDir (".herdr-relay." + [System.Guid]::NewGuid().ToString('N') + ".tmp")

        try {
            Copy-Item -LiteralPath $binSrc -Destination $tmpBin -Force
            Move-Item -LiteralPath $tmpBin -Destination $destPath -Force
        } catch {
            if (Test-Path -LiteralPath $tmpBin) {
                Remove-Item -LiteralPath $tmpBin -Force -ErrorAction SilentlyContinue
            }
            throw
        }

        Add-ToUserPath -Dir $installDir

        Write-Host "Installed herdr-relay to $destPath"
        & $destPath --version
        if ($LASTEXITCODE -ne 0) {
            throw "Installed binary failed version check with exit code $LASTEXITCODE."
        }
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
