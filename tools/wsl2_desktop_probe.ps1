# Capability probe for a disposable GitHub-hosted Windows runner. The report
# distinguishes visible windows from oc-box desktop behavior, which is not run.
param([switch]$InventoryOnly, [switch]$CheckExplorerDrop)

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
    wslg_wayland_socket = $null
    wslg_x11_socket = $null
    wslg_x11_display = $null
    wslg_x11_viewable = $null
    wslg_viewer_state = 'not-run'
    wslg_window = $false
    cleanup_verified = $null
    explorer_drop = 'not-run'
    drop_witness_entered = $false
    clipboard_delivery = 'not-run'
    ocbox_viewer_launch = 'not-run'
    process_status = 'not-run'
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

function Start-ProbeProcess([string]$Executable, [string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    [void]$process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
    [void]$process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    return $process
}

function Invoke-ProbeCommand([string]$Executable, [string[]]$Arguments, [int]$Seconds) {
    $report.process_status = 'launching'
    $process = Start-ProbeProcess $Executable $Arguments
    try {
        if (-not $process.WaitForExit($Seconds * 1000)) {
            $report.process_status = 'timed-out'
            $process.Kill()
            if (-not $process.WaitForExit(2000)) { $report.process_status = 'cleanup-unverified' }
            throw 'probe-command-time-limit'
        }
        if ($process.ExitCode -ne 0) {
            $report.process_status = 'nonzero-exit'
            throw 'probe-command-failed'
        }
        $report.process_status = 'exited'
    } finally { $process.Dispose() }
}

function Test-ProbeDistro([string]$Name) {
    $registry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if (-not (Test-Path -LiteralPath $registry)) { return $false }
    foreach ($entry in Get-ChildItem -LiteralPath $registry) {
        $registered = Get-ItemPropertyValue -LiteralPath $entry.PSPath -Name DistributionName -ErrorAction SilentlyContinue
        if ($registered -eq $Name) { return $true }
    }
    return $false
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

function ConvertTo-ProbeLinuxPath([string]$Path) {
    $drive = [regex]::Match($Path, '^([a-zA-Z]):\\')
    if (-not $drive.Success) { throw 'unsupported-probe-drive' }
    return '/mnt/' + $drive.Groups[1].Value.ToLowerInvariant() + $Path.Substring(2).Replace('\', '/')
}

function Wait-ProbeMarker([string]$Path, [int]$Seconds) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (Test-Path -LiteralPath $Path) { return $true }
        Start-Sleep -Milliseconds 250
    } while ($deadline.Elapsed.TotalSeconds -lt $Seconds)
    return $false
}

$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$distro = "OcBoxDesktopProbe-$suffix"
$work = Join-Path $env:RUNNER_TEMP $distro
$wslExe = Join-Path $env:WINDIR 'System32\wsl.exe'
$terminalProcess = $null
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

    if ($terminal -and -not $CheckExplorerDrop) {
        $terminalTitle = "OcBoxTerminalProbe-$suffix"
        Write-Output 'Checkpoint: launch Windows Terminal.'
        try {
            $terminalProcess = Start-ProbeProcess $terminal.Source @(
                '-w', 'new', 'new-tab', '--title', $terminalTitle, '--suppressApplicationTitle',
                'cmd.exe', '/k', 'echo', 'oc-box-desktop-capability-probe'
            )
            $terminalWindow = Wait-ProbeWindow $terminalTitle
            $report.terminal_window = $terminalWindow -ne [IntPtr]::Zero
        } catch { $report.terminal_window = $false }
        Write-Output "Windows Terminal window visible: $($report.terminal_window)."
    }

    $failure = 'wslg-package-unavailable'
    if (-not ($report.wslg_package -or $CheckExplorerDrop)) { throw $failure }
    $failure = 'rootfs-download-or-integrity-check-failed'
    Write-Output 'Checkpoint: fetch the checksum-pinned WSL rootfs.'
    New-Item -ItemType Directory -Path $work | Out-Null
    $archive = Join-Path $work 'ubuntu-rootfs.tar.gz'
    $curl = Join-Path $env:WINDIR 'System32\curl.exe'
    Invoke-ProbeCommand $curl @('--fail', '--location', '--max-time', '45', '--output', $archive, $env:WSL_ROOTFS_URL) 50
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $env:WSL_ROOTFS_SHA256) { throw $failure }

    $failure = 'wsl2-import-failed'
    Write-Output 'Checkpoint: import a fresh WSL2 probe distro.'
    $importAttempted = $true
    Invoke-ProbeCommand $wslExe @('--import', $distro, (Join-Path $work 'distro'), $archive, '--version', '2') 45
    $failure = 'wsl-probe-user-unavailable'
    $root = @('-d', $distro, '-u', 'root', '--')
    Invoke-ProbeCommand $wslExe ($root + @('useradd', '-m', 'tester')) 15

    $tester = @('-d', $distro, '-u', 'tester', '--exec')
    Write-Output 'Checkpoint: inventory WSLg sockets before installing any GUI application.'
    foreach ($socket in @(
        @{ field = 'wslg_wayland_socket'; path = '/mnt/wslg/runtime-dir/wayland-0' },
        @{ field = 'wslg_x11_socket'; path = '/tmp/.X11-unix/X0' }
    )) {
        $report[$socket.field] = $false
        try {
            Invoke-ProbeCommand $wslExe ($tester + @('test', '-S', $socket.path)) 8
            $report[$socket.field] = $true
        } catch { }
    }
    if ($CheckExplorerDrop) {
        Write-Output 'Checkpoint: stage a checksum-pinned probe Python without guest package installation.'
        $report.explorer_drop = 'probe-python-unavailable'
        $file = Join-Path $work 'drop-result'
        try {
            $pythonArchive = Join-Path $work 'probe-python.tar.gz'
            Invoke-ProbeCommand $curl @('--fail', '--location', '--max-time', '45', '--output', $pythonArchive, $env:WSL_PROBE_PYTHON_URL) 50
            if ((Get-FileHash -LiteralPath $pythonArchive -Algorithm SHA256).Hash -ine $env:WSL_PROBE_PYTHON_SHA256) {
                throw 'probe-python-integrity-failed'
            }
            $linuxArchive = ConvertTo-ProbeLinuxPath $pythonArchive
            Invoke-ProbeCommand $wslExe ($root + @('tar', '-xzf', $linuxArchive, '-C', '/opt')) 35
            $report.explorer_drop = 'fixture-preflight-unavailable'
            $terminalTitle = "OcBoxTerminalProbe-$suffix"
            $explorerDir = Join-Path $work 'Explorer'
            New-Item -ItemType Directory -Path $explorerDir | Out-Null
            $png = [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
            [IO.File]::WriteAllBytes((Join-Path $explorerDir 'oc-box-drop-probe.png'), $png)
            $witness = ConvertTo-ProbeLinuxPath (Join-Path $env:GITHUB_WORKSPACE 'tools\wsl2_explorer_drop_witness.py')
            $linuxWork = ConvertTo-ProbeLinuxPath $work
            Invoke-ProbeCommand $wslExe ($tester + @('/opt/python/bin/python3', '-I', '-B', $witness, $linuxWork, '--preflight')) 12

            $report.explorer_drop = 'portable-terminal-unavailable'
            Write-Output 'Checkpoint: open a checksum-pinned portable Windows Terminal profile.'
            $zip = Join-Path $work 'terminal.zip'
            Invoke-ProbeCommand $curl @('--fail', '--location', '--max-time', '45', '--output', $zip, $env:WSL_PROBE_TERMINAL_URL) 50
            if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $env:WSL_PROBE_TERMINAL_SHA256) {
                throw 'probe-terminal-integrity-failed'
            }
            $terminalDir = Join-Path $work 'portable-terminal'
            Expand-Archive -LiteralPath $zip -DestinationPath $terminalDir
            $executables = @(Get-ChildItem -LiteralPath $terminalDir -File -Recurse -Filter WindowsTerminal.exe)
            if ($executables.Count -ne 1) { throw 'portable-terminal-executable-unverified' }
            $portable = $executables[0]
            New-Item -ItemType File -Path (Join-Path $portable.DirectoryName '.portable') | Out-Null
            $settingsDir = Join-Path $portable.DirectoryName 'settings'
            New-Item -ItemType Directory -Path $settingsDir | Out-Null
            $profile = @{
                guid = [Guid]::NewGuid().ToString('B')
                name = $terminalTitle
                commandline = '"{0}" -d {1} -u tester --exec /opt/python/bin/python3 -I -B "{2}" "{3}"' -f $wslExe, $distro, $witness, $linuxWork
                pathTranslationStyle = 'wsl'
                closeOnExit = 'never'
            }
            @{ defaultProfile = $profile.guid; profiles = @{ list = @($profile) } } | ConvertTo-Json -Depth 5 |
                Set-Content -LiteralPath (Join-Path $settingsDir 'settings.json') -Encoding utf8
            $terminalProcess = Start-ProbeProcess $portable.FullName @(
                '-w', 'new', 'new-tab', '--title', $terminalTitle, '--suppressApplicationTitle'
            )
            $terminalWindow = Wait-ProbeWindow $terminalTitle
            $report.terminal_window = $terminalWindow -ne [IntPtr]::Zero
            if (-not $report.terminal_window) { throw 'drop-terminal-window-unavailable' }
            $report.explorer_drop = 'terminal-witness-not-ready'
            if (-not (Wait-ProbeMarker (Join-Path $work 'drop-ready') 10)) { throw 'drop-witness-not-ready' }
            $report.explorer_drop = 'explorer-input-not-observed'
            $desktopShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $drag = Join-Path $env:GITHUB_WORKSPACE 'tools\wsl2_explorer_drag.ps1'
            Invoke-ProbeCommand $desktopShell @('-NoProfile', '-NonInteractive', '-File', $drag, $explorerDir, $terminalTitle) 24
            $report.explorer_drop = 'drop-result-unavailable'
            [void](Wait-ProbeMarker $file 32)
        } catch { }
        $report.drop_witness_entered = Test-Path -LiteralPath (Join-Path $work 'drop-entered')
        if (Test-Path -LiteralPath $file) {
            $observed = (Get-Content -LiteralPath $file -TotalCount 1).Trim()
            if ($observed -in @('capture-observed', 'fixture-source-refused', 'unexpected-paste-path', 'unexpected-capture',
                    'no-bracketed-file-drop', 'input-without-a-file-paste', 'windows-terminal-profile-unavailable', 'drop-witness-unavailable')) {
                $report.explorer_drop = $observed
            }
        }
        Write-Output "Explorer drop witness: $($report.explorer_drop)."
    }

    $failure = 'wslg-package-unavailable'
    if (-not $report.wslg_package) { throw $failure }
    $failure = 'wslg-x11-socket-unavailable'
    if (-not $report.wslg_x11_socket) { throw $failure }
    $failure = 'wslg-viewer-provisioning-failed'
    Write-Output 'Checkpoint: provision the synthetic Linux viewer.'
    $apt = $root + @('apt-get', '-qq', '-o', 'Acquire::Retries=0', '-o', 'Acquire::http::Timeout=8', '-o', 'Acquire::https::Timeout=8')
    Invoke-ProbeCommand $wslExe ($apt + @('update')) 45
    $viewerPackages = @('x11-utils')
    if ($CheckExplorerDrop) { $viewerPackages += @('wl-clipboard', 'xclip') }
    Invoke-ProbeCommand $wslExe ($apt + @('install', '-y', '--no-install-recommends') + $viewerPackages) 50
    Write-Output 'Checkpoint: verify the WSLg display connection.'
    $report.wslg_x11_display = $false
    $failure = 'wslg-x11-display-unavailable'
    Invoke-ProbeCommand $wslExe ($tester + @('xdpyinfo')) 8
    $report.wslg_x11_display = $true

    if ($CheckExplorerDrop -and (Test-Path -LiteralPath (Join-Path $work 'drop-preflight'))) {
        Write-Output 'Checkpoint: offer a synthetic bitmap from the real Windows clipboard to WSLg.'
        $desktopShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $desktopInput = Join-Path $env:GITHUB_WORKSPACE 'tools\wsl2_explorer_drag.ps1'
        $clipboardCommand = @('-NoProfile', '-NonInteractive', '-STA', '-File', $desktopInput)
        $report.clipboard_delivery = 'windows-clipboard-unavailable'
        $clipboardOffered = $false
        try {
            Invoke-ProbeCommand $desktopShell ($clipboardCommand + @('-ClipboardOnly')) 8
            $clipboardOffered = $true
            $report.clipboard_delivery = 'clipboard-result-unavailable'
            Start-Sleep -Milliseconds 600
            Invoke-ProbeCommand $wslExe ($tester + @('/opt/python/bin/python3', '-I', '-B', $witness, $linuxWork, '--clipboard-bridge')) 8
            $observed = (Get-Content -LiteralPath (Join-Path $work 'clipboard-result') -TotalCount 1).Trim()
            if ($observed -in @('clipboard-pixels-observed', 'unexpected-clipboard-pixels', 'clipboard-read-refused',
                    'clipboard-selection-not-image', 'clipboard-png-refused')) {
                $report.clipboard_delivery = $observed
            }
        } catch { }
        finally {
            if ($clipboardOffered) {
                try { Invoke-ProbeCommand $desktopShell ($clipboardCommand + @('-ClearClipboard')) 8 }
                catch { $report.clipboard_delivery = 'probe-clipboard-cleanup-unverified' }
            }
        }
        Write-Output "Windows-to-WSLg clipboard witness: $($report.clipboard_delivery)."
    }

    $failure = 'wslg-window-unavailable'
    Write-Output 'Checkpoint: open a visible WSLg window.'
    $viewerTitle = "OcBoxWslgProbe-$suffix"
    $viewer = Start-ProbeProcess $wslExe @(
        '-d', $distro, '-u', 'tester', '--', 'xmessage', '-title', $viewerTitle,
        '-timeout', '30', 'oc-box-desktop-capability-probe'
    )
    $report.wslg_window = (Wait-ProbeWindow $viewerTitle) -ne [IntPtr]::Zero
    $report.wslg_viewer_state = if ($viewer.HasExited) { 'exited' } else { 'running' }
    $report.wslg_x11_viewable = $false
    try {
        Invoke-ProbeCommand $wslExe ($tester + @('sh', '-c', 'xwininfo -name "$1" | grep -q "Map State: IsViewable"', 'probe', $viewerTitle)) 4
        $report.wslg_x11_viewable = $true
    } catch { }
    if (-not $report.wslg_window) { throw $failure }
    $report.result = if ($report.terminal_window) { 'desktop-capabilities-observed' } else { 'windows-terminal-window-unavailable' }
} catch {
    $report.result = $failure
} finally {
    $probeProcessStatus = $report.process_status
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
        if ($null -ne $terminalProcess) {
            if ($terminalWindow -eq [IntPtr]::Zero -and -not $terminalProcess.HasExited) { $terminalClosed = $false }
            $terminalProcess.Dispose()
        }
        if ($importAttempted) {
            if (Test-ProbeDistro $distro) {
                Invoke-ProbeCommand $wslExe @('--terminate', $distro) 10
                if ($null -ne $viewer -and -not $viewer.WaitForExit(5000)) { throw 'viewer-exit-unverified' }
                Invoke-ProbeCommand $wslExe @('--unregister', $distro) 10
                if (Test-ProbeDistro $distro) { throw 'distro-still-registered' }
            } elseif ($report.result -eq 'wsl2-import-failed' -and $probeProcessStatus -in @('timed-out', 'cleanup-unverified')) {
                throw 'import-cleanup-unverified'
            }
        }
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Recurse -Force
        }
        $report.cleanup_verified = $terminalClosed -and $report.wsl_version_query -ne 'cleanup-unverified' -and
            $report.clipboard_delivery -ne 'probe-clipboard-cleanup-unverified' -and
            $probeProcessStatus -ne 'cleanup-unverified' -and -not (Test-Path -LiteralPath $work)
    } catch { $report.cleanup_verified = $false }
    finally { if ($null -ne $viewer) { $viewer.Dispose() } }

    $report.process_status = $probeProcessStatus
    $summary = $report | ConvertTo-Json
    Write-Output $summary
    @('### Windows desktop capability probe', '```json', $summary, '```') |
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8
}
if ($report.result -ne 'desktop-capabilities-observed' -or -not $report.cleanup_verified -or
    ($CheckExplorerDrop -and $report.explorer_drop -ne 'capture-observed')) {
    exit 1
}
