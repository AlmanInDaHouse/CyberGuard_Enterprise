import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

// A program in a console of its own, ended with a real Ctrl+C (Windows). Node's `kill("SIGINT")` is
// a forced termination there, under which a program's own stop does not run, and a Ctrl+C raised in
// this process's console would reach every program that shares it, the test run included. So a
// PowerShell starts the program in a new, hidden console and, asked for it, joins that console and
// raises the event there, where it ignores it itself.

const SCRIPT = `$ErrorActionPreference = 'Stop'
Add-Type -Namespace OwnConsole -Name Native -MemberDefinition '
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool FreeConsole();
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool AttachConsole(uint pid);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleCtrlHandler(System.IntPtr handler, bool add);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GenerateConsoleCtrlEvent(uint type, uint group);
'
$out = [Console]::Out
# A shell that starts its programs in groups of their own has them ignore Ctrl+C, and what they start
# inherits it: the program is to hear it whatever this ran under.
$null = [OwnConsole.Native]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)
$program = Start-Process -FilePath $env:CG_OWN_CONSOLE_FILE -ArgumentList $env:CG_OWN_CONSOLE_ARGUMENTS -WindowStyle Hidden -PassThru
$null = $program.Handle
$out.WriteLine("pid $($program.Id)")
# The stream's own read, which waits on another thread; the reader's does not.
$asked = [Console]::OpenStandardInput().ReadAsync((New-Object byte[] 1), 0, 1)
while (-not $asked.Wait(100)) { if ($program.HasExited) { break } }
if (-not $program.HasExited) {
  $null = [OwnConsole.Native]::FreeConsole()
  if (-not [OwnConsole.Native]::AttachConsole([uint32]$program.Id)) { $program.Kill(); throw 'its console was not joined' }
  $null = [OwnConsole.Native]::SetConsoleCtrlHandler([IntPtr]::Zero, $true)
  if (-not [OwnConsole.Native]::GenerateConsoleCtrlEvent(0, 0)) { $program.Kill(); throw 'no Ctrl+C was raised' }
}
if (-not $program.WaitForExit(30000)) { $program.Kill(); throw 'it did not end within 30 s of its Ctrl+C' }
$out.WriteLine("exit $($program.ExitCode)")
`;

export interface OwnConsole {
  /** The program's exit code, once it ended, by itself or by `ctrlC`. */
  exited: Promise<number>;
  /** Raise a Ctrl+C in its console; nothing when it has ended. */
  ctrlC(): void;
}

/** Start `file` with `args`, none of which holds a quote. */
export function startInOwnConsole(file: string, args: readonly string[]): OwnConsole {
  const dir = mkdtempSync(join(tmpdir(), "cg-own-console-"));
  const script = join(dir, "own-console.ps1");
  writeFileSync(script, SCRIPT);
  const shell = spawn(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script],
    {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      // Not on its command line, where PowerShell would read the quotes its own way.
      env: {
        ...process.env,
        CG_OWN_CONSOLE_FILE: file,
        CG_OWN_CONSOLE_ARGUMENTS: args.map((arg) => `"${arg}"`).join(" "),
      },
    },
  );
  let code: number | undefined;
  let stderr = "";
  shell.stderr.on("data", (d: Buffer) => {
    stderr += d.toString("utf8");
  });
  createInterface({ input: shell.stdout }).on("line", (line) => {
    const found = /^exit (-?\d+)$/.exec(line.trim());
    if (found?.[1] !== undefined) code = Number(found[1]);
  });
  const exited = new Promise<number>((resolve, reject) => {
    shell.on("error", reject);
    shell.on("close", (status) => {
      rmSync(dir, { recursive: true, force: true });
      if (code !== undefined) resolve(code);
      else reject(new Error(`the program's console ended with ${status}: ${stderr.trim()}`));
    });
  });
  // Awaited by the test some time after it starts.
  exited.catch(() => {});
  return {
    exited,
    ctrlC() {
      shell.stdin.end("\n");
    },
  };
}
