# Invoked under Windows PowerShell for its desktop UI Automation assemblies.
# Operates on one synthetic Explorer folder and the named probe Terminal only.
param(
    [string]$Directory,
    [string]$TerminalTitle,
    [switch]$ClipboardOnly,
    [switch]$ClearClipboard
)

$ErrorActionPreference = 'Stop'
try {
    if ($ClipboardOnly -or $ClearClipboard) {
        Add-Type -AssemblyName 'System.Windows.Forms'
        if ($ClearClipboard) {
            [System.Windows.Forms.Clipboard]::Clear()
            exit 0
        }
        Add-Type -AssemblyName 'System.Drawing'
        $image = [System.Drawing.Bitmap]::new(2, 1)
        try {
            $image.SetPixel(0, 0, [System.Drawing.Color]::Red)
            $image.SetPixel(1, 0, [System.Drawing.Color]::Blue)
            [System.Windows.Forms.Clipboard]::SetImage($image)
        } finally { $image.Dispose() }
        exit 0
    }
    if (-not ($Directory -and $TerminalTitle)) { exit 2 }

    Add-Type -AssemblyName 'UIAutomationClient'
    Add-Type -AssemblyName 'UIAutomationTypes'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class OcBoxExplorerDrag {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindow(string className, string title);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr window, int command);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr window, int x, int y, int width, int height, bool repaint);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint x, uint y, uint data, IntPtr extra);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    public static IntPtr FindTitle(string title) { return FindWindow(null, title); }
}
'@
    [void][OcBoxExplorerDrag]::SetProcessDPIAware()
    $terminal = [OcBoxExplorerDrag]::FindTitle($TerminalTitle)
    if ($terminal -eq [IntPtr]::Zero) { exit 2 }

    $shell = New-Object -ComObject Shell.Application
    $shell.Open($Directory)
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $explorer = [IntPtr]::Zero
    do {
        foreach ($window in $shell.Windows()) {
            try {
                if ($window.Document.Folder.Self.Path -ieq $Directory) {
                    $explorer = [IntPtr][long]$window.HWND
                    break
                }
            } catch { }
        }
        if ($explorer -eq [IntPtr]::Zero) { Start-Sleep -Milliseconds 250 }
    } until ($explorer -ne [IntPtr]::Zero -or $stopwatch.Elapsed.TotalSeconds -ge 8)
    if ($explorer -eq [IntPtr]::Zero) { exit 3 }

    try {
        $width = [OcBoxExplorerDrag]::GetSystemMetrics(0)
        $height = [OcBoxExplorerDrag]::GetSystemMetrics(1)
        if ($width -lt 800 -or $height -lt 480) { exit 4 }
        $middle = [int]($width / 2)
        [void][OcBoxExplorerDrag]::ShowWindow($explorer, 9)
        [void][OcBoxExplorerDrag]::ShowWindow($terminal, 9)
        if (-not [OcBoxExplorerDrag]::MoveWindow($explorer, 0, 0, $middle - 12, $height - 72, $true) -or
            -not [OcBoxExplorerDrag]::MoveWindow($terminal, $middle + 4, 0, $width - $middle - 12, $height - 72, $true)) {
            exit 4
        }
        [void][OcBoxExplorerDrag]::SetForegroundWindow($explorer)
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($explorer)
        $type = [System.Windows.Automation.AutomationElement]::ControlTypeProperty
        $name = [System.Windows.Automation.AutomationElement]::NameProperty
        $scope = [System.Windows.Automation.TreeScope]::Descendants
        $listItem = [System.Windows.Automation.PropertyCondition]::new($type, [System.Windows.Automation.ControlType]::ListItem)
        $stopwatch.Restart()
        $file = $null
        do {
            foreach ($label in @('oc-box-drop-probe.png', 'oc-box-drop-probe')) {
                $named = [System.Windows.Automation.PropertyCondition]::new($name, $label)
                $match = [System.Windows.Automation.AndCondition]::new([System.Windows.Automation.Condition[]]@($listItem, $named))
                $file = $root.FindFirst($scope, $match)
                if ($file) { break }
            }
            if (-not $file) { Start-Sleep -Milliseconds 250 }
        } until ($file -or $stopwatch.Elapsed.TotalSeconds -ge 6)
        if (-not $file) { exit 5 }

        $bounds = $file.Current.BoundingRectangle
        if ($bounds.IsEmpty -or $file.Current.IsOffscreen) { exit 5 }
        $x = [int]($bounds.Left + [Math]::Min(12, $bounds.Width / 2))
        $y = [int]($bounds.Top + $bounds.Height / 2)
        if ($x -lt 0 -or $x -ge $middle -or $y -lt 0 -or $y -ge $height) { exit 5 }
        $targetX = $middle + [int](($width - $middle) / 2)
        $targetY = [int]($height / 2)
        if (-not [OcBoxExplorerDrag]::SetCursorPos($x, $y)) { exit 6 }
        [OcBoxExplorerDrag]::mouse_event(2, 0, 0, 0, [IntPtr]::Zero)
        try {
            for ($step = 1; $step -le 15; $step++) {
                Start-Sleep -Milliseconds 85
                $nextX = [int]($x + ($targetX - $x) * $step / 15)
                $nextY = [int]($y + ($targetY - $y) * $step / 15)
                if (-not [OcBoxExplorerDrag]::SetCursorPos($nextX, $nextY)) { exit 6 }
            }
            Start-Sleep -Milliseconds 250
        } finally { [OcBoxExplorerDrag]::mouse_event(4, 0, 0, 0, [IntPtr]::Zero) }
    } finally { [void][OcBoxExplorerDrag]::PostMessage($explorer, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) }
} catch { exit 7 }
