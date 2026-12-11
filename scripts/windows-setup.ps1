# ============================================================================
# Hidden-Bytes - one-shot Windows bootstrap
# ----------------------------------------------------------------------------
# Installs a local, per-user toolchain under <repo>\.tools and builds the
# project. No administrator rights are required.
#
#   Go      -> .tools\go\bin\go.exe              (latest stable, zip)
#   Python  -> .tools\python\python.exe          (embeddable, for .py payloads)
#   Make    -> .tools\make\bin\make.exe          (GNU Make 4.4.1, optional)
#
# Outputs:
#   bin\evasion.exe
#   bin\polymorph.exe
#   testdata\target.exe
#
# Usage (from the repository root):
#   powershell -ExecutionPolicy Bypass -File .\scripts\windows-setup.ps1
#
# Optional switches:
#   -SkipPython        do not install Python
#   -SkipMake          do not install GNU Make
#   -GoVersion go1.21.13   pin a specific Go version
# ============================================================================

[CmdletBinding()]
param(
    [string]$GoVersion = "",
    [string]$PythonVersion = "3.12.10",
    [switch]$SkipPython,
    [switch]$SkipMake
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    # Older .NET may already negotiate TLS 1.2; ignore.
}

# ----------------------------------------------------------------------------
# Paths and architecture
# ----------------------------------------------------------------------------

$ScriptDir = $PSScriptRoot
$Root = Split-Path -Parent $ScriptDir
$Tools = Join-Path $Root ".tools"

if (-not (Test-Path -LiteralPath $Root)) {
    throw "Repository root not found: $Root"
}
New-Item -ItemType Directory -Force -Path $Tools | Out-Null

$Arch = "amd64"
try {
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    if ($osArch -eq "Arm64") {
        $Arch = "arm64"
    }
} catch {
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        $Arch = "arm64"
    }
}

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    OK: $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "    WARN: $Message" -ForegroundColor Yellow
}

function Add-ToPath {
    param([Parameter(Mandatory = $true)][string]$Directory)

    $Directory = [System.IO.Path]::GetFullPath($Directory)
    if (-not (Test-Path -LiteralPath $Directory)) {
        return
    }

    $sep = [System.IO.Path]::PathSeparator
    $session = @($env:Path -split [Regex]::Escape($sep) | Where-Object { $_ -ne "" })
    if (-not ($session -contains $Directory)) {
        $env:Path = $Directory + $sep + $env:Path
    }

    # Persist for future shells. If the environment is locked down (or the
    # script is run on a non-Windows host for testing), keep the session PATH.
    try {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ([string]::IsNullOrWhiteSpace($userPath)) {
            [Environment]::SetEnvironmentVariable("Path", $Directory, "User")
            return
        }

        $parts = @($userPath -split [Regex]::Escape($sep) | Where-Object { $_ -ne "" })
        if (-not ($parts -contains $Directory)) {
            $newPath = $userPath.TrimEnd($sep) + $sep + $Directory
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        }
    } catch {
        # Session PATH was already updated above.
    }
}

function Get-RemoteFile {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile
    )

    Write-Host "    downloading $Url"
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & $curl.Source -fL --retry 3 --retry-delay 2 --connect-timeout 20 -o $OutFile $Url
        if ($LASTEXITCODE -ne 0) {
            throw "curl failed (exit $LASTEXITCODE) for $Url"
        }
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $OutFile
    }
    Unblock-File -LiteralPath $OutFile -ErrorAction SilentlyContinue
}

# ----------------------------------------------------------------------------
# Go
# ----------------------------------------------------------------------------

function Resolve-Go {
    $local = Join-Path $Tools "go\bin\go.exe"
    if (Test-Path -LiteralPath $local) {
        return $local
    }
    foreach ($name in @("go.exe", "go")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
    }
    return $null
}

function Ensure-Go {
    Write-Step "Go toolchain"

    $go = Resolve-Go
    if ($go) {
        Add-ToPath (Split-Path -Parent $go)
        & $go version
        Write-Ok "using $go"
        return
    }

    $version = $GoVersion
    if (-not $version) {
        try {
            $feed = Invoke-RestMethod -UseBasicParsing -Uri "https://go.dev/VERSION?m=text"
            $version = (@($feed -split "`n")[0]).Trim()
        } catch {
            $version = "go1.21.13"
        }
    }
    if ($version -notmatch "^go") {
        $version = "go$version"
    }

    $zip = Join-Path $Tools "go.zip"
    $dest = Join-Path $Tools "go"
    $url = "https://go.dev/dl/$version.windows-$Arch.zip"
    Get-RemoteFile -Url $url -OutFile $zip

    if (Test-Path -LiteralPath $dest) {
        Remove-Item -LiteralPath $dest -Recurse -Force
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $Tools -Force

    $go = Join-Path $dest "bin\go.exe"
    if (-not (Test-Path -LiteralPath $go)) {
        throw "Go archive did not contain bin\go.exe"
    }
    Add-ToPath (Split-Path -Parent $go)
    & $go version
    Write-Ok "installed $version ($Arch) at $dest"
}

# ----------------------------------------------------------------------------
# Python
# ----------------------------------------------------------------------------

function Resolve-Python {
    $local = Join-Path $Tools "python\python.exe"
    if (Test-Path -LiteralPath $local) {
        return $local
    }
    foreach ($name in @("python.exe", "python3.exe", "py.exe", "python", "python3")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if (-not $cmd) {
            continue
        }
        try {
            $output = & $cmd.Source --version 2>&1
            if ($LASTEXITCODE -eq 0 -and "$output" -match "Python\s+\d") {
                return $cmd.Source
            }
        } catch {
            # Microsoft Store alias or broken install; try the next candidate.
        }
    }
    return $null
}

function Ensure-Python {
    if ($SkipPython) {
        Write-Warn "skipping Python (-SkipPython)"
        return
    }

    Write-Step "Python runtime"

    $python = Resolve-Python
    if ($python) {
        Add-ToPath (Split-Path -Parent $python)
        & $python --version
        Write-Ok "using $python"
        return
    }

    $zip = Join-Path $Tools "python.zip"
    $dest = Join-Path $Tools "python"
    $url = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-$Arch.zip"
    Get-RemoteFile -Url $url -OutFile $zip

    if (Test-Path -LiteralPath $dest) {
        Remove-Item -LiteralPath $dest -Recurse -Force
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force

    $python = Join-Path $dest "python.exe"
    if (-not (Test-Path -LiteralPath $python)) {
        throw "Python archive did not contain python.exe"
    }
    Add-ToPath $dest
    & $python --version
    Write-Ok "installed Python $PythonVersion ($Arch) at $dest"
}

# ----------------------------------------------------------------------------
# GNU Make (optional)
# ----------------------------------------------------------------------------

function Resolve-Make {
    $local = Join-Path $Tools "make\bin\make.exe"
    if (Test-Path -LiteralPath $local) {
        return $local
    }
    $cmd = Get-Command make.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    return $null
}

function Ensure-Make {
    if ($SkipMake) {
        Write-Warn "skipping GNU Make (-SkipMake)"
        return
    }

    Write-Step "GNU Make"

    $make = Resolve-Make
    if ($make) {
        Add-ToPath (Split-Path -Parent $make)
        & $make --version | Select-Object -First 1
        Write-Ok "using $make"
        return
    }

    try {
        $zip = Join-Path $Tools "make.zip"
        $dest = Join-Path $Tools "make"
        $url = "https://sourceforge.net/projects/ezwinports/files/make-4.4.1-without-guile-w32-bin.zip/download"
        Get-RemoteFile -Url $url -OutFile $zip

        if (Test-Path -LiteralPath $dest) {
            Remove-Item -LiteralPath $dest -Recurse -Force
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force

        $make = Join-Path $dest "bin\make.exe"
        if (-not (Test-Path -LiteralPath $make)) {
            throw "Make archive did not contain bin\make.exe"
        }
        Add-ToPath (Join-Path $dest "bin")
        & $make --version | Select-Object -First 1
        Write-Ok "installed GNU Make at $dest"
    } catch {
        Write-Warn "GNU Make could not be installed: $($_.Exception.Message)"
        Write-Warn "This is optional: the script builds everything with Go directly."
    }
}

# ----------------------------------------------------------------------------
# Build
# ----------------------------------------------------------------------------

function Invoke-Build {
    Write-Step "Building the project"

    $go = Resolve-Go
    if (-not $go) {
        throw "Go is not available"
    }

    Push-Location $Root
    try {
        New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null

        $env:CGO_ENABLED = "0"
        $env:GOOS = "windows"
        $env:GOARCH = $Arch
        $env:GO111MODULE = "on"

        $targets = @(
            @{ Out = "internal\loader\stub_windows.exe"; Pkg = ".\cmd\stub" },
            @{ Out = "bin\evasion.exe";                  Pkg = ".\cmd\evasion" },
            @{ Out = "bin\polymorph.exe";                Pkg = ".\cmd\polymorph" },
            @{ Out = "testdata\target.exe";              Pkg = ".\testdata\target" }
        )

        foreach ($target in $targets) {
            Write-Host "    go build -> $($target.Out)"
            & $go build -trimpath -buildvcs=false -ldflags "-s -w" -o $target.Out $target.Pkg
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for $($target.Pkg)"
            }
        }
    } finally {
        Pop-Location
    }
}

function Show-Results {
    Write-Step "Result"

    $files = @("bin\evasion.exe", "bin\polymorph.exe", "testdata\target.exe")
    foreach ($file in $files) {
        $path = Join-Path $Root $file
        if (Test-Path -LiteralPath $path) {
            $size = (Get-Item -LiteralPath $path).Length
            Write-Host ("    {0}  ({1:N0} bytes)" -f $file, $size)
        } else {
            Write-Warn "missing $file"
        }
    }

    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  1. Edit cmd\polymorph\pyload\pyload.py and set HOST/PORT."
    Write-Host "  2. Start a listener: nc -lvnp 4444"
    Write-Host "  3. Generate: .\bin\polymorph.exe --generate .\poly.exe --payload .\cmd\polymorph\pyload\pyload.py"
    Write-Host "  4. Run:      .\poly.exe"
    Write-Host ""
    Write-Host "Keep the binaries in a writable folder: polymorph rewrites itself on every run." -ForegroundColor Yellow
    Write-Host "Run everything only inside the isolated Windows VM." -ForegroundColor Yellow
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

Write-Host "Hidden-Bytes Windows setup" -ForegroundColor Magenta
Write-Host "  repository: $Root"
Write-Host "  tools:      $Tools"
Write-Host "  arch:       $Arch"

try {
    Ensure-Go
    Ensure-Python
    Ensure-Make
    Invoke-Build
    Show-Results
    Write-Host ""
    Write-Host "Done." -ForegroundColor Green
    exit 0
} catch {
    Write-Host ""
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    exit 1
}
