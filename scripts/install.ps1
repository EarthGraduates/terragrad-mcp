# Terragrad standalone installer for Windows x64.
# CLI is open-source; Terragrad Hub control plane remains Private Preview.
$ErrorActionPreference = "Stop"
$Repo = "EarthGraduates/terragrad-mcp"
$Version = if ($env:TERRAGRAD_VERSION) { $env:TERRAGRAD_VERSION } else { "latest" }
$Asset = "terragrad-windows-x64.exe"
$InstallDir = Join-Path $env:LOCALAPPDATA "Terragrad\bin"
$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("terragrad-install-" + [guid]::NewGuid().ToString("N"))

function Cleanup {
  if (Test-Path $Tmp) { Remove-Item -Recurse -Force $Tmp }
}

try {
  New-Item -ItemType Directory -Path $Tmp | Out-Null

  if ($Version -eq "latest") {
    $latest = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -MaximumRedirection 5
    $Version = ($latest.BaseResponse.ResponseUri.AbsolutePath -split "/")[-1]
  }
  if ($Version -notmatch "^v[0-9]") {
    throw "could not resolve a semantic release tag from '$Version'"
  }

  $Base = "https://github.com/$Repo/releases/download/$Version"
  $BinPath = Join-Path $Tmp $Asset
  $SumsPath = Join-Path $Tmp "SHA256SUMS.txt"
  Invoke-WebRequest -Uri "$Base/$Asset" -OutFile $BinPath
  Invoke-WebRequest -Uri "$Base/SHA256SUMS.txt" -OutFile $SumsPath

  $hits = @()
  Get-Content $SumsPath | ForEach-Object {
    $parts = ($_ -split "\s+") | Where-Object { $_ }
    if ($parts.Count -ge 2) {
      $name = $parts[1].TrimStart("*")
      if ($name -eq $Asset) { $hits += $parts[0].ToLower() }
    }
  }
  if ($hits.Count -ne 1) {
    throw "SHA256SUMS.txt must contain exactly one line for $Asset"
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $BinPath).Hash.ToLower()
  if ($actual -ne $hits[0]) {
    throw "SHA-256 mismatch for $Asset"
  }

  $gh = Get-Command gh -ErrorAction SilentlyContinue
  if ($gh) {
    $ghOut = & gh attestation verify $BinPath --repo $Repo 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      if ($ghOut -match "not logged|not authenticated|gh auth login|authentication required|HTTP 401|unauthorized|offline|network|Could not resolve|No such host|Connection refused|timed out|timeout") {
        Write-Warning "gh is installed but attestation verify could not complete (not logged in or offline); SHA-256 matched, continuing"
      } else {
        throw "gh attestation verify failed"
      }
    }
  }

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  $Dest = Join-Path $InstallDir "terragrad.exe"
  Copy-Item -Force $BinPath $Dest

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath) { $userPath = "" }
  $parts = $userPath.Split(";") | Where-Object { $_ }
  if ($parts -notcontains $InstallDir) {
    $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "Appended $InstallDir to the user PATH. Open a new terminal to use terragrad."
  }

  Write-Host "Installed $Dest ($Version)"
  Write-Host "CLI is open-source. Terragrad Hub control plane is in Private Preview."
  Write-Host "Next: terragrad setup"
}
catch {
  Cleanup
  Write-Error $_
  exit 1
}
finally {
  Cleanup
}
