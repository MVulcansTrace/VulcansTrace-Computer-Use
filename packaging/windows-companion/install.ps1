[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "VulcansTrace\VTCU\companion"),
    [string]$PythonPath = "",
    [switch]$SkipDependencies,
    [switch]$Upgrade,
    [ValidateRange(10, 600)]
    [int]$StartupTimeoutSeconds = 90
)

$ErrorActionPreference = "Stop"
$PackageRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$ManifestPath = Join-Path $PackageRoot "manifest.json"
if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    throw "Package manifest is missing: $ManifestPath"
}
$Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($Manifest.package -ne "vulcanstrace-windows-companion" -or $Manifest.schema_version -ne 1) {
    throw "Unsupported Windows companion package manifest"
}
if ([int]$Manifest.protocol -lt 1 -or $Manifest.install_scope -ne "per-user" -or $Manifest.service_installed -ne $false) {
    throw "Package manifest widens the supported companion scope"
}

$ExpectedFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
[void]$ExpectedFiles.Add([IO.Path]::GetFullPath($ManifestPath))
foreach ($Entry in $Manifest.files) {
    $Relative = [string]$Entry.path -replace '/', '\'
    $Candidate = [IO.Path]::GetFullPath((Join-Path $PackageRoot $Relative))
    if (-not $Candidate.StartsWith($PackageRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Manifest path escapes package root: $($Entry.path)"
    }
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        throw "Package file is missing: $($Entry.path)"
    }
    $Item = Get-Item -LiteralPath $Candidate
    if ($Item.Length -ne [long]$Entry.bytes) {
        throw "Package size mismatch: $($Entry.path)"
    }
    $Digest = (Get-FileHash -LiteralPath $Candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Digest -ne [string]$Entry.sha256) {
        throw "Package digest mismatch: $($Entry.path)"
    }
    [void]$ExpectedFiles.Add($Candidate)
}
$ReparseEntries = @(Get-ChildItem -LiteralPath $PackageRoot -Recurse -Force | Where-Object {
    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
})
if ($ReparseEntries.Count -ne 0) {
    throw "Package contains a reparse point: $($ReparseEntries[0].FullName)"
}
$ActualFiles = @(Get-ChildItem -LiteralPath $PackageRoot -Recurse -Force -File)
foreach ($Item in $ActualFiles) {
    if (-not $ExpectedFiles.Contains([IO.Path]::GetFullPath($Item.FullName))) {
        throw "Package contains an unregistered file: $($Item.FullName)"
    }
}
if ($ActualFiles.Count -ne $ExpectedFiles.Count) {
    throw "Package file set does not match its manifest"
}

$Target = [IO.Path]::GetFullPath($InstallRoot)
$LocalRoot = [IO.Path]::GetFullPath($env:LOCALAPPDATA)
$AllowedRoot = [IO.Path]::GetFullPath((Join-Path $LocalRoot "VulcansTrace\VTCU"))
if (-not $Target.StartsWith($AllowedRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "InstallRoot must be below the per-user VulcansTrace root"
}
$Parent = Split-Path -Parent $Target
if ([string]::IsNullOrWhiteSpace($Parent) -or $Target -eq [IO.Path]::GetPathRoot($Target)) {
    throw "InstallRoot must name a bounded child directory"
}
New-Item -ItemType Directory -Force -Path $Parent | Out-Null
$Cursor = $Target
while ($Cursor.StartsWith($LocalRoot, [StringComparison]::OrdinalIgnoreCase)) {
    if (Test-Path -LiteralPath $Cursor) {
        $CursorItem = Get-Item -LiteralPath $Cursor -Force
        if (($CursorItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "InstallRoot traverses a reparse point: $Cursor"
        }
    }
    if ($Cursor.Equals($LocalRoot, [StringComparison]::OrdinalIgnoreCase)) { break }
    $Cursor = Split-Path -Parent $Cursor
}
if ((Test-Path -LiteralPath $Target) -and -not $Upgrade) {
    throw "InstallRoot already exists; pass -Upgrade for an atomic replacement"
}
if ($SkipDependencies -and [string]::IsNullOrWhiteSpace($PythonPath)) {
    throw "-SkipDependencies requires an already-qualified -PythonPath"
}

$ManifestDigest = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$Utf8 = [Text.UTF8Encoding]::new($false)
# What the WSL bridge starts (src/windows_companion.py): the same bootstrap and the same session arguments, so
# that the companion verified here is the companion a federated session will launch.
$Bootstrap = @'
import os,runpy,sys;os.environ['VTCU_UIA_WORKER']='1';repo=sys.argv.pop(1);sys.path.insert(0,repo);sys.argv[0]='src';runpy.run_module('src',run_name='__main__')
'@

function Get-CompanionInterpreter {
    # The interpreter that answers must be the one named, and the one the companion is written for.
    param([string]$Python)
    $Probe = "import json,sys,sysconfig;print(json.dumps({'implementation':sys.implementation.name,'version':'.'.join(map(str,sys.version_info[:3])),'platform':sys.platform,'free_threaded':bool(sysconfig.get_config_var('Py_GIL_DISABLED')),'executable':sys.executable}))"
    $Text = & $Python -X utf8 -I -c $Probe
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($Text)) {
        throw "Python interpreter did not identify itself: $Python"
    }
    $Identity = ($Text | Select-Object -Last 1) | ConvertFrom-Json
    if ($Identity.implementation -ne "cpython" -or $Identity.platform -ne "win32" -or $Identity.free_threaded -or
        -not ([string]$Identity.version).StartsWith("3.11.")) {
        $Build = if ($Identity.free_threaded) { " (free-threaded)" } else { "" }
        throw "The Windows companion requires regular CPython 3.11; $Python is $($Identity.implementation) $($Identity.version)$Build on $($Identity.platform)"
    }
    if (-not [IO.Path]::GetFullPath([string]$Identity.executable).Equals([IO.Path]::GetFullPath($Python), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Python interpreter $Python answers as $($Identity.executable); name the interpreter itself"
    }
    return $Identity
}

function Assert-InstalledApplication {
    # The installed application is exactly the manifest's: every file, its bytes, and nothing else.
    param([string]$Root)
    $Registered = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($Entry in $Manifest.files) {
        $Relative = [string]$Entry.path
        if (-not $Relative.StartsWith("app/")) { continue }
        $Candidate = [IO.Path]::GetFullPath((Join-Path $Root ($Relative -replace '/', '\')))
        if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
            throw "Installed file is missing: $Relative"
        }
        if ((Get-FileHash -LiteralPath $Candidate -Algorithm SHA256).Hash.ToLowerInvariant() -ne [string]$Entry.sha256) {
            throw "Installed file differs from its manifest entry: $Relative"
        }
        [void]$Registered.Add($Candidate)
    }
    foreach ($Item in @(Get-ChildItem -LiteralPath (Join-Path $Root "app") -Recurse -Force -File)) {
        if (-not $Registered.Contains([IO.Path]::GetFullPath($Item.FullName))) {
            throw "Installed application contains an unregistered file: $($Item.FullName)"
        }
    }
}

function ConvertTo-NativeArgument {
    param([string]$Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $Escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $Escaped = [regex]::Replace($Escaped, '(\\+)$', '$1$1')
    return '"' + $Escaped + '"'
}

function Get-CompanionProcessTree {
    # Every process descended from the companion this installer started, by identifier and creation time.
    param([int]$RootId, [DateTime]$RootStarted)
    $Rows = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate |
        Where-Object { $_.CreationDate -and $_.CreationDate -ge $RootStarted.AddSeconds(-2) })
    $Known = @{ $RootId = $true }
    $Tree = New-Object Collections.ArrayList
    do {
        $Added = $false
        foreach ($Row in $Rows) {
            $Id = [int]$Row.ProcessId
            if (-not $Known.ContainsKey($Id) -and $Known.ContainsKey([int]$Row.ParentProcessId)) {
                $Known[$Id] = $true
                [void]$Tree.Add([pscustomobject]@{ Id = $Id; Created = $Row.CreationDate })
                $Added = $true
            }
        }
    } while ($Added)
    return , $Tree.ToArray()
}

function Get-CompanionSurvivors {
    param([object[]]$Tree)
    if ($Tree.Count -eq 0) { return , @() }
    $Running = @(Get-CimInstance Win32_Process -Property ProcessId, CreationDate)
    return , @($Tree | Where-Object {
        $Member = $_
        @($Running | Where-Object { [int]$_.ProcessId -eq $Member.Id -and $_.CreationDate -eq $Member.Created }).Count -ne 0
    })
}

function Read-CompanionFrame {
    param([Diagnostics.Process]$Process, [DateTime]$Deadline, [string]$What)
    $Remaining = [int][Math]::Max(1, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
    $Line = $Process.StandardOutput.ReadLineAsync()
    if (-not $Line.Wait($Remaining)) { throw "it did not send $What within the startup timeout" }
    if ($null -eq $Line.Result) { throw "it closed its protocol stream before $What" }
    try { return $Line.Result | ConvertFrom-Json } catch { throw "instead of $What it sent a line that is not JSON" }
}

function Send-CompanionRequest {
    param([Diagnostics.Process]$Process, [DateTime]$Deadline, [string]$Request, [string]$What)
    $Bytes = $Utf8.GetBytes($Request + "`n")
    $Process.StandardInput.BaseStream.Write($Bytes, 0, $Bytes.Length)
    $Process.StandardInput.BaseStream.Flush()
    return Read-CompanionFrame $Process $Deadline "an answer to $What"
}

function Invoke-CompanionStartupCheck {
    # Start the INSTALLED companion as a federated session starts it, complete a handshake that can have no
    # desktop effect (ready, hello, status, close), and see it gone. Anything else is a failed installation.
    param([string]$Python, [string]$AppRoot, [string]$ReceiptPath, [string]$WorkRoot, [int]$TimeoutSeconds)
    $Protocol = [int]$Manifest.protocol
    $Arguments = @("-X", "utf8", "-u", "-c", $Bootstrap, $AppRoot, "session", "--output", (Join-Path $WorkRoot "output"), "--no-initial-observe", "--no-selector-memory", "--no-annotate", "--verbosity", "compact")
    $Info = [Diagnostics.ProcessStartInfo]::new()
    $Info.FileName = $Python
    $Info.Arguments = ($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ }) -join " "
    $Info.WorkingDirectory = $WorkRoot
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardInput = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    $Info.StandardOutputEncoding = $Utf8
    $Info.StandardErrorEncoding = $Utf8
    # The verification leaves no byte-code in the application it has just compared with its manifest.
    $Info.EnvironmentVariables["PYTHONDONTWRITEBYTECODE"] = "1"
    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $Process = [Diagnostics.Process]::Start($Info)
    $Started = $Process.StartTime
    $ErrorText = $Process.StandardError.ReadToEndAsync()
    $Tree = @()
    try {
        try {
            $Ready = Read-CompanionFrame $Process $Deadline "a ready frame"
            if ($Ready.event -ne "ready" -or $Ready.ok -ne $true -or $Ready.protocol -ne $Protocol) {
                throw "its first frame is not a protocol-$Protocol ready frame"
            }
            $Hello = Send-CompanionRequest $Process $Deadline ('{"id":1,"command":"hello","client_protocol":' + $Protocol + '}') "hello"
            if ($Hello.ok -ne $true -or $Hello.result.protocol -ne $Protocol) {
                throw "hello was not answered at protocol $Protocol"
            }
            $Served = $Hello.result.runtime_provenance
            if ($Served.installed -ne $true -or $Served.verified -ne $true) {
                throw "it does not report a verified installation: $(@($Served.errors) -join '; ')$($Served.reason)"
            }
            if (-not ([string]$Served.app_root).Equals($AppRoot, [StringComparison]::OrdinalIgnoreCase)) {
                throw "it serves $($Served.app_root), not the installed $AppRoot"
            }
            $ReceiptDigest = (Get-FileHash -LiteralPath $ReceiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ([string]$Served.manifest_sha256 -ne $ManifestDigest -or [string]$Served.version -ne [string]$Manifest.version -or
                [string]$Served.install_receipt_sha256 -ne $ReceiptDigest) {
                throw "it reports another package, version or install receipt than the one installed"
            }
            $Status = Send-CompanionRequest $Process $Deadline '{"id":2,"command":"status"}' "status"
            if ($Status.ok -ne $true -or $null -eq $Status.result.actions -or $Status.result.actions -ne 0) {
                throw "status did not report a session with zero actions"
            }
            $Tree = Get-CompanionProcessTree $Process.Id $Started
            $Close = Send-CompanionRequest $Process $Deadline '{"id":3,"command":"close"}' "close"
            if ($Close.ok -ne $true) { throw "close was refused" }
            $Process.StandardInput.Close()
            if (-not $Process.WaitForExit([int][Math]::Max(1, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds))) {
                throw "it did not exit after close within the startup timeout"
            }
            if ($Process.ExitCode -ne 0) { throw "it exited with a non-zero status after close" }
            $Settle = [DateTime]::UtcNow.AddSeconds(15)
            $Survivors = Get-CompanionSurvivors $Tree
            while ($Survivors.Count -ne 0 -and [DateTime]::UtcNow -lt $Settle) {
                Start-Sleep -Milliseconds 500
                $Survivors = Get-CompanionSurvivors $Tree
            }
            if ($Survivors.Count -ne 0) { throw "it left $($Survivors.Count) process(es) running after it exited" }
        } catch {
            $Reason = $_.Exception.Message
            # Only what this installer started is ended: the companion by its handle, its descendants by
            # identifier and creation time.
            $Exit = ""
            if ($Process.HasExited) {
                $Exit = " (exit code $($Process.ExitCode))"
            } else {
                $Tree = Get-CompanionProcessTree $Process.Id $Started
                $Process.Kill()
                [void]$Process.WaitForExit(10000)
                $Exit = " (still running; ended by the installer)"
            }
            foreach ($Member in (Get-CompanionSurvivors $Tree)) {
                Stop-Process -Id $Member.Id -Force -ErrorAction SilentlyContinue
            }
            $Said = ""
            if ($ErrorText.Wait(5000) -and -not [string]::IsNullOrWhiteSpace($ErrorText.Result)) {
                $Said = "`n" + ((($ErrorText.Result -split "`r?`n") | Where-Object { $_ } | Select-Object -Last 12) -join "`n")
            }
            throw "Installed companion startup verification failed: $Reason$Exit$Said"
        }
    } finally {
        $Process.Dispose()
    }
}

$Suffix = [Guid]::NewGuid().ToString("N")
$Staging = Join-Path $Parent ("." + (Split-Path -Leaf $Target) + ".stage-" + $Suffix)
$Backup = Join-Path $Parent ("." + (Split-Path -Leaf $Target) + ".backup-" + $Suffix)
$VerifyRoot = Join-Path $Parent ("." + (Split-Path -Leaf $Target) + ".verify-" + $Suffix)
$MovedOld = $false
$MovedNew = $false
$Installed = $false
try {
    New-Item -ItemType Directory -Path $Staging | Out-Null
    Copy-Item -LiteralPath (Join-Path $PackageRoot "app") -Destination (Join-Path $Staging "app") -Recurse

    $ValidationPython = $PythonPath
    $FinalPython = $PythonPath
    if ([string]::IsNullOrWhiteSpace($PythonPath)) {
        $Launcher = Get-Command py.exe -ErrorAction Stop
        & $Launcher.Source -3.11 -m venv (Join-Path $Staging "venv")
        if ($LASTEXITCODE -ne 0) { throw "CPython 3.11 virtual environment creation failed" }
        $ValidationPython = Join-Path $Staging "venv\Scripts\python.exe"
        $FinalPython = Join-Path $Target "venv\Scripts\python.exe"
    } else {
        $ValidationPython = [IO.Path]::GetFullPath($PythonPath)
        $FinalPython = $ValidationPython
        if (-not (Test-Path -LiteralPath $ValidationPython -PathType Leaf)) {
            throw "PythonPath does not exist: $ValidationPython"
        }
    }
    [void](Get-CompanionInterpreter $ValidationPython)

    if (-not $SkipDependencies) {
        & $ValidationPython -m pip install --disable-pip-version-check -r (Join-Path $Staging "app\requirements-windows-companion.txt")
        if ($LASTEXITCODE -ne 0) { throw "Windows companion dependency installation failed" }
    }

    # The modules a session starts from, not the bare package: an application that cannot import them is
    # refused here, before an existing installation is moved aside.
    $StagingApp = Join-Path $Staging "app"
    & $ValidationPython -X utf8 -B -c "import sys;sys.path.insert(0,sys.argv[1]);import src.cli,src.session;sys.exit(3) if src.session.DesktopSession.PROTOCOL_VERSION!=int(sys.argv[2]) else print('vtcu-companion-import-ok')" $StagingApp ([string][int]$Manifest.protocol)
    if ($LASTEXITCODE -eq 3) { throw "Installed companion serves another protocol than its manifest's $([int]$Manifest.protocol)" }
    if ($LASTEXITCODE -ne 0) { throw "Installed companion import check failed: its session modules do not import under $ValidationPython" }

    $FinalApp = Join-Path $Target "app"
    # Every option fixed here must be one `src session` accepts: the launcher has no startup check of its own,
    # and an option the CLI refuses ends it with exit 2 before the session starts (--no-coverage).
    $LauncherText = @"
@echo off
set "PYTHONPATH=$FinalApp"
"$FinalPython" -X utf8 -u -m src session --no-initial-observe --no-selector-memory --no-annotate --verbosity compact %*
"@
    [IO.File]::WriteAllText((Join-Path $Staging "vtcu-companion.cmd"), $LauncherText, $Utf8)

    $Receipt = [ordered]@{
        schema_version = 1
        package = "vulcanstrace-windows-companion"
        version = [string]$Manifest.version
        protocol = [int]$Manifest.protocol
        install_root = $Target
        app_root = $FinalApp
        python = $FinalPython
        dependencies_skipped = [bool]$SkipDependencies
        service_installed = $false
        manifest_sha256 = $ManifestDigest
    }
    $Receipt | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Staging "install-receipt.json") -Encoding UTF8

    if (Test-Path -LiteralPath $Target) {
        Move-Item -LiteralPath $Target -Destination $Backup
        $MovedOld = $true
    }
    Move-Item -LiteralPath $Staging -Destination $Target
    $MovedNew = $true

    # The receipt stays only if the companion now in place, under the interpreter the receipt names, starts.
    [void](Get-CompanionInterpreter $FinalPython)
    Assert-InstalledApplication $Target
    New-Item -ItemType Directory -Path $VerifyRoot | Out-Null
    Invoke-CompanionStartupCheck -Python $FinalPython -AppRoot $FinalApp -ReceiptPath (Join-Path $Target "install-receipt.json") -WorkRoot $VerifyRoot -TimeoutSeconds $StartupTimeoutSeconds
    $Installed = $true
    "vtcu-companion-startup-ok"

    if ($MovedOld) {
        Remove-Item -LiteralPath $Backup -Recurse -Force
    }
    Get-Content -LiteralPath (Join-Path $Target "install-receipt.json") -Raw -Encoding UTF8
} finally {
    if (Test-Path -LiteralPath $VerifyRoot) {
        Remove-Item -LiteralPath $VerifyRoot -Recurse -Force
    }
    if (-not $Installed) {
        if (Test-Path -LiteralPath $Staging) {
            Remove-Item -LiteralPath $Staging -Recurse -Force
        }
        if ($MovedNew -and (Test-Path -LiteralPath $Target)) {
            # An installation that did not prove it starts is not left in place, and never with its receipt.
            Remove-Item -LiteralPath (Join-Path $Target "install-receipt.json") -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $Target -Recurse -Force
        }
        if ($MovedOld -and -not (Test-Path -LiteralPath $Target) -and (Test-Path -LiteralPath $Backup)) {
            Move-Item -LiteralPath $Backup -Destination $Target
        }
    }
}
