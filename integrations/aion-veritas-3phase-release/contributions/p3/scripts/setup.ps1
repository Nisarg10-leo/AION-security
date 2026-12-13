$ErrorActionPreference = 'Stop'
$version = '5.26.35'
$installRoot = Join-Path $env:LOCALAPPDATA 'AION\neo4j'
$neoHome = Join-Path $installRoot "neo4j-community-$version"
$archive = Join-Path $env:TEMP "neo4j-community-$version-windows.zip"
$download = "https://dist.neo4j.org/neo4j-community-$version-windows.zip"

if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
    throw 'Neo4j 5.26 requires a compatible Java runtime. Install JDK 21, then rerun this script.'
}
if (-not (Test-Path (Join-Path $neoHome 'bin\neo4j-admin.bat'))) {
    New-Item -ItemType Directory -Force -Path $installRoot | Out-Null
    Write-Host "Downloading Neo4j Community $version from dist.neo4j.org..."
    Invoke-WebRequest -Uri $download -OutFile $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $installRoot -Force
}

$envFile = Join-Path (Split-Path $PSScriptRoot -Parent) '.env'
if (-not (Test-Path $envFile)) {
    $bytes = New-Object byte[] 36
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $password = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', 'x').Replace('/', 'y')
    Set-Content -LiteralPath $envFile -Value "NEO4J_PASSWORD=$password" -Encoding ascii
    & (Join-Path $neoHome 'bin\neo4j-admin.bat') dbms set-initial-password $password
    if ($LASTEXITCODE -ne 0) { throw 'Neo4j initial password configuration failed.' }
    Write-Host 'Created local .env with a randomly generated password (ignored by Git).'
} else {
    Write-Host 'Using existing local .env; password was not displayed.'
}

Write-Host "Neo4j home: $neoHome"
Write-Host "Java: $((java -version 2>&1 | Select-Object -First 1))"
Write-Host 'Install complete. Start with .\scripts\start.ps1.'
