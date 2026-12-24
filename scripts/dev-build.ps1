# Compilation Debug rapide (copie miroir hors de Documents) - affiche uniquement erreurs et avertissements.
param([string]$Project = 'src\Rempart.UI\Rempart.UI.csproj', [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug')
$root = Split-Path -Parent $PSScriptRoot
$mirror = Join-Path $env:LOCALAPPDATA 'Rempart\build-src'
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user atomic-etape.ps1 /NFL /NDL /NJH /NJS /NP | Out-Null
Push-Location $mirror
$out = dotnet build $Project -c $Configuration -nologo -v q "-clp:NoSummary;ForceNoAlign" 2>&1 | Out-String -Width 8192
$code = $LASTEXITCODE
Pop-Location
$out -split "`n" | Where-Object { $_ -match ': (error|warning) ' } | ForEach-Object {
    $l = $_.Trim() -replace '\s*\[[A-Za-z]:\\[^\]]*\]\s*$', '' -replace '^.*?\\build-src\\', ''
    $l.Substring(0, [Math]::Min(300, $l.Length))
} | Select-Object -Unique -First 60
if ($code -eq 0) { Write-Output "BUILD OK" } else { Write-Output "BUILD FAILED ($code)" }
exit $code
