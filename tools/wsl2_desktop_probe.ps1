# Capability probe for a disposable GitHub-hosted Windows runner. The report
# distinguishes visible windows from oc-box desktop behavior, which is not run.
param([switch]$InventoryOnly)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$report = [ordered]@{
    source = $env:GITHUB_SHA
    interactive_process = [Environment]::UserInteractive
    explorer_in_session = $false
    unlocked_input_desktop = $false
    terminal_command = $false
    terminal_window = $false
    wslg_package = $false
    wsl_version_query = 'not-run'
    wslg_window = $false
    cleanup_verified = $null
    explorer_drop = 'not-run'
    clipboard_delivery = 'not-run'
    ocbox_viewer_launch = 'not-run'
    result = 'not-run'
}

function Get-WslgPackageStatus {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:WINDIR 'System32\wsl.exe'), '--version')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(8000)) {
            $process.Kill()
            if (-not $process.WaitForExit(2000)) { return 'cleanup-unverified' }
            return 'timed-out'
        }
        if ($process.ExitCode -ne 0 -or -not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) {
            return 'unavailable'
        }
        if (($stdout.Result -replace "`0", '') -match '(?im)^WSLg version\s*:\s*[0-9.]+') {
            return 'wslg-listed'
        }
        return 'wslg-not-listed'
    } finally { $process.Dispose() }
}

function Invoke-ProbeWsl([string[]]$Arguments, [string]$Failure) {
    & wsl.exe @Arguments *> $null
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}

function Get-ProbeDistros {
    $names = & wsl.exe --list --quiet 2>$null
    $code = $LASTEXITCODE
    $lines = ($names -join "`n") -replace "`0", ''
    if ($lines -match 'no installed distributions') { return }
    if ($code -ne 0) { throw 'distro-inventory-unavailable' }
    foreach ($name in ($lines -split "`n")) { $name.Trim() }
}

function Wait-ProbeWindow([string]$Title) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $window = [OcBoxDesktopProbe]::VisibleWindow($Title)
        if ($window -ne [IntPtr]::Zero) { return $window }
        Start-Sleep -Milliseconds 250
    } while ($deadline.Elapsed.TotalSeconds -lt 12)
    return [IntPtr]::Zero
}

$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$distro = "OcBoxDesktopProbe-$suffix"
$work = Join-Path $env:RUNNER_TEMP $distro
$terminalWindow = [IntPtr]::Zero
$viewer = $null
$importAttempted = $false
$failure = 'desktop-api-unavailable'
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class OcBoxDesktopProbe {
    [DllImport("user32.dll")] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern bool GetUserObjectInformation(IntPtr handle, int index, StringBuilder value, uint bytes, out uint size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindow(string className, string title);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

    public static bool DefaultInputDesktop() {
        IntPtr desktop = OpenInputDesktop(0, false, 1);
        if (desktop == IntPtr.Zero) return false;
        try {
            var name = new StringBuilder(128);
            uint size;
            return GetUserObjectInformation(desktop, 2, name, 256, out size) &&
                String.Equals(name.ToString(), "Default", StringComparison.OrdinalIgnoreCase);
        } finally {
            CloseDesktop(desktop);
        }
    }

    public static IntPtr VisibleWindow(string title) {
        IntPtr window = FindWindow(null, title);
        return IsWindowVisible(window) ? window : IntPtr.Zero;
    }
}
'@
    $sessionId = (Get-Process -Id $PID).SessionId
    $report.explorer_in_session = [bool](Get-Process explorer -ErrorAction SilentlyContinue |
        Where-Object SessionId -eq $sessionId)
    $report.unlocked_input_desktop = $sessionId -gt 0 -and [OcBoxDesktopProbe]::DefaultInputDesktop()
    $terminal = Get-Command wt.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $report.terminal_command = $null -ne $terminal
    Write-Output "Desktop inventory: interactive=$($report.interactive_process), explorer=$($report.explorer_in_session), unlocked=$($report.unlocked_input_desktop), terminal_command=$($report.terminal_command)."
    $failure = 'wsl-version-query-failed'
    $report.wsl_version_query = Get-WslgPackageStatus
    $report.wslg_package = $report.wsl_version_query -eq 'wslg-listed'
    if ($report.wsl_version_query -eq 'cleanup-unverified') { throw $failure }
    if ($InventoryOnly) {
        $report.result = 'inventory-recorded'
        return
    }

    $failure = 'interactive-desktop-unavailable'
    if (-not ($report.interactive_process -and $report.explorer_in_session -and $report.unlocked_input_desktop)) {
        throw $failure
    }

    if ($terminal) {
        $terminalTitle = "OcBoxTerminalProbe-$suffix"
        try {
            Start-Process -FilePath $terminal.Source -ArgumentList @(
                '-w', 'new', 'new-tab', '--title', $terminalTitle, '--suppressApplicationTitle',
                'cmd.exe', '/k', 'echo', 'oc-box desktop capability probe'
            )
            $terminalWindow = Wait-ProbeWindow $terminalTitle
            $report.terminal_window = $terminalWindow -ne [IntPtr]::Zero
        } catch { $report.terminal_window = $false }
    }

    $failure = 'wslg-package-unavailable'
    if (-not $report.wslg_package) { throw $failure }
    $failure = 'rootfs-download-or-integrity-check-failed'
    New-Item -ItemType Directory -Path $work | Out-Null
    $archive = Join-Path $work 'ubuntu-rootfs.tar.gz'
    Invoke-WebRequest -Uri $env:WSL_ROOTFS_URL -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $env:WSL_ROOTFS_SHA256) { throw $failure }

    $failure = 'wsl2-import-failed'
    $importAttempted = $true
    Invoke-ProbeWsl @('--import', $distro, (Join-Path $work 'distro'), $archive, '--version', '2') $failure
    $failure = 'wslg-viewer-provisioning-failed'
    Invoke-ProbeWsl @('-d', $distro, '-u', 'root', '--', 'apt-get', '-qq', 'update') $failure
    Invoke-ProbeWsl @('-d', $distro, '-u', 'root', '--', 'apt-get', '-qq', 'install', '-y', '--no-install-recommends', 'x11-utils') $failure
    Invoke-ProbeWsl @('-d', $distro, '-u', 'root', '--', 'useradd', '-m', 'tester') $failure

    $failure = 'wslg-window-unavailable'
    $viewerTitle = "OcBoxWslgProbe-$suffix"
    $viewer = Start-Process -FilePath 'wsl.exe' -ArgumentList @(
        '-d', $distro, '-u', 'tester', '--', 'xmessage', '-title', $viewerTitle,
        '-timeout', '18', 'oc-box-desktop-capability-probe'
    ) -WindowStyle Hidden -PassThru
    $report.wslg_window = (Wait-ProbeWindow $viewerTitle) -ne [IntPtr]::Zero
    if (-not $report.wslg_window) { throw $failure }
    $report.result = if ($report.terminal_window) { 'desktop-capabilities-observed' } else { 'windows-terminal-window-unavailable' }
} catch {
    $report.result = $failure
} finally {
    try {
        $terminalClosed = $true
        if ($terminalWindow -ne [IntPtr]::Zero) {
            [void][OcBoxDesktopProbe]::PostMessage($terminalWindow, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            do {
                $terminalClosed = [OcBoxDesktopProbe]::VisibleWindow($terminalTitle) -eq [IntPtr]::Zero
                if (-not $terminalClosed) { Start-Sleep -Milliseconds 250 }
            } until ($terminalClosed -or $deadline.Elapsed.TotalSeconds -ge 5)
        }
        if ($importAttempted -and $distro -in (Get-ProbeDistros)) {
            Invoke-ProbeWsl @('--terminate', $distro) 'wsl-terminate-failed'
            if ($null -ne $viewer -and -not $viewer.WaitForExit(5000)) { throw 'viewer-exit-unverified' }
            Invoke-ProbeWsl @('--unregister', $distro) 'wsl-unregister-failed'
            if ($distro -in (Get-ProbeDistros)) { throw 'distro-still-registered' }
        }
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Recurse -Force
        }
        $report.cleanup_verified = $terminalClosed -and $report.wsl_version_query -ne 'cleanup-unverified' -and -not (Test-Path -LiteralPath $work)
    } catch { $report.cleanup_verified = $false }

    $summary = $report | ConvertTo-Json
    Write-Output $summary
    @('### Windows desktop capability probe', '```json', $summary, '```') |
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8
}
if ($report.result -ne 'desktop-capabilities-observed' -or -not $report.cleanup_verified) {
    exit 1
}
