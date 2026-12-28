# Runs a command in a console window of its own. After a line on stdin it presses Ctrl-C or
# Ctrl-Break there, or closes the window. Exits with the exit code of the command.
param([string]$Program, [string]$Arguments, [string]$Event)
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OtherConsole {
  delegate bool Handler(uint type);
  static readonly Handler Swallow = type => true;
  [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
  [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(Handler handler, bool add);
  [DllImport("kernel32.dll")] static extern bool AttachConsole(uint process);
  [DllImport("kernel32.dll")] static extern bool FreeConsole();
  [DllImport("kernel32.dll")] static extern bool GenerateConsoleCtrlEvent(uint type, uint group);
  [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
  // A process that ignores Ctrl-C passes that on to the processes it starts.
  public static void HeedCtrlC() { SetConsoleCtrlHandler(IntPtr.Zero, false); }
  public static bool Send(uint process, string type) {
    FreeConsole();
    if (!AttachConsole(process)) return false;
    // This process is attached too now, and must survive the event.
    SetConsoleCtrlHandler(Swallow, true);
    if (type != "close") return GenerateConsoleCtrlEvent(type == "break" ? 1u : 0u, 0);
    IntPtr window = GetConsoleWindow();
    FreeConsole();
    return PostMessage(window, 0x10, IntPtr.Zero, IntPtr.Zero); // WM_CLOSE
  }
}
'@
[OtherConsole]::HeedCtrlC()
$process = Start-Process $Program -ArgumentList $Arguments -PassThru -WindowStyle Hidden
$null = $process.Handle # without this the exit code is not kept
$null = [Console]::In.ReadLine()
if ($process.HasExited -or -not [OtherConsole]::Send($process.Id, $Event)) { exit 101 }
if (-not $process.WaitForExit(10000)) { $process.Kill(); exit 102 }
exit $process.ExitCode
