$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$neoHome = Join-Path $env:LOCALAPPDATA 'AION\neo4j\neo4j-community-5.26.35'
$envFile = Join-Path $root '.env'
if (-not (Test-Path (Join-Path $neoHome 'bin\neo4j-admin.bat'))) {
    throw 'Neo4j is not installed. Run .\scripts\setup.ps1 first.'
}
if (-not (Test-Path $envFile)) { throw 'Local .env is missing. Run .\scripts\setup.ps1 first.' }
$pair = Get-Content $envFile | ConvertFrom-StringData
$env:NEO4J_PASSWORD = $pair['NEO4J_PASSWORD']
$env:NEO4J_HOME = $neoHome
$workbench = Join-Path $root 'scripts\neo4j_workbench.py'
& (Join-Path $root '.venv\Scripts\python.exe') $workbench check *> $null
if ($LASTEXITCODE -eq 0) {
    Write-Host 'Neo4j already accepts authenticated local connections.'
    exit 0
}
$stdout = Join-Path $neoHome 'logs\console-stdout.log'
$stderr = Join-Path $neoHome 'logs\console-stderr.log'
$neoBat = Join-Path $neoHome 'bin\neo4j.bat'
$neoCommand = '"{0}" console' -f $neoBat
$serverProcess = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $neoCommand) `
    -WorkingDirectory $neoHome -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    Start-Sleep -Seconds 2
    & (Join-Path $root '.venv\Scripts\python.exe') $workbench check *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Neo4j started (console process $($serverProcess.Id)); logs: $neoHome\logs"
        & (Join-Path $root '.venv\Scripts\python.exe') $workbench check
        exit 0
    }
    if ($serverProcess.HasExited) { break }
}
Get-Content $stderr -Tail 25 -ErrorAction SilentlyContinue
Get-Content $stdout -Tail 25 -ErrorAction SilentlyContinue
throw "Neo4j did not become ready. Review logs under $neoHome\logs."
