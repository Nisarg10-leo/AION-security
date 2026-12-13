$ErrorActionPreference = 'Stop'
$neoHome = Join-Path $env:LOCALAPPDATA 'AION\neo4j\neo4j-community-5.26.35'
$root = Split-Path $PSScriptRoot -Parent
$workbench = Join-Path $root 'scripts\neo4j_workbench.py'
if (-not (Test-Path (Join-Path $neoHome 'bin\neo4j-admin.bat'))) {
    throw 'Neo4j install was not found.'
}

& (Join-Path $root '.venv\Scripts\python.exe') $workbench check *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Neo4j is already stopped.'
    exit 0
}

$consoleServer = Get-CimInstance Win32_Process | Where-Object {
    $_.Name -eq 'java.exe' -and $_.CommandLine -like "*$neoHome*--console-mode*"
} | Select-Object -First 1

if ($consoleServer) {
    if (-not ('AionNeo4jConsoleControl' -as [type])) {
        Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class AionNeo4jConsoleControl {
 [DllImport("kernel32.dll", SetLastError=true)] public static extern bool AttachConsole(uint processId);
 [DllImport("kernel32.dll", SetLastError=true)] public static extern bool FreeConsole();
 [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
 [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);
}
'@
    }
    [void][AionNeo4jConsoleControl]::FreeConsole()
    if (-not [AionNeo4jConsoleControl]::AttachConsole([uint32]$consoleServer.ProcessId)) {
        throw "Could not attach to the Neo4j console (Win32 $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
    }
    [void][AionNeo4jConsoleControl]::SetConsoleCtrlHandler([IntPtr]::Zero, $true)
    $signalSent = [AionNeo4jConsoleControl]::GenerateConsoleCtrlEvent(0, 0)
    if (-not $signalSent) {
        [void][AionNeo4jConsoleControl]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)
        [void][AionNeo4jConsoleControl]::FreeConsole()
        throw "Graceful Ctrl+C signal failed (Win32 $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
    }
    $stopped = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        Start-Sleep -Seconds 1
        if (-not (Get-NetTCPConnection -State Listen -LocalPort 7687 -ErrorAction SilentlyContinue)) {
            $stopped = $true
            break
        }
    }
    if ($stopped) { Start-Sleep -Seconds 4 }
    [void][AionNeo4jConsoleControl]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)
    [void][AionNeo4jConsoleControl]::FreeConsole()
    if (-not $stopped) { throw 'Neo4j did not close its Bolt listener after the graceful stop request.' }
    Write-Host 'Neo4j stopped cleanly.'
    exit 0
}

$env:NEO4J_HOME = $neoHome
& (Join-Path $neoHome 'bin\neo4j-admin.bat') server stop
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    Start-Sleep -Seconds 1
    & (Join-Path $root '.venv\Scripts\python.exe') $workbench check *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host 'Neo4j stopped cleanly.'; exit 0 }
}
throw 'Neo4j still accepts authenticated connections after the stop request.'
