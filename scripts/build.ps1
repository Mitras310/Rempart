<#
  Rempart - compilation.

  Les sources sont dans Documents, protege par l'"Acces controle aux dossiers" de Windows Defender,
  qui interdit a dotnet/MSBuild d'y ecrire (la compilation WPF a besoin d'un fichier temporaire
  a cote du .csproj). Plutot que d'affaiblir cette protection, ce script copie les sources dans
  %LOCALAPPDATA%\Rempart\build-src et compile depuis cette copie.

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1                 # compilation Release
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Publish        # + dossier de distribution
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Configuration Debug
#>
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$Publish,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:LOCALAPPDATA 'Rempart'
$mirror = Join-Path $work 'build-src'
$dist = Join-Path $work 'dist'

Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo atomic-etape.ps1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources (robocopy $LASTEXITCODE)" }

Push-Location $mirror
try {
    Write-Host "==> Compilation ($Configuration)" -ForegroundColor Cyan
    dotnet build "src\Rempart.Service\Rempart.Service.csproj" -c $Configuration -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de compilation du service" }
    dotnet build "src\Rempart.UI\Rempart.UI.csproj" -c $Configuration -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de compilation de l'interface" }

    if ($SelfTest) {
        Write-Host "==> Auto-test du moteur" -ForegroundColor Cyan
        dotnet build "src\Rempart.SelfTests\Rempart.SelfTests.csproj" -c $Configuration -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de compilation de l'auto-test" }
        & (Join-Path $work "artifacts\bin\Rempart.Service\$($Configuration.ToLowerInvariant())\Rempart.Service.exe") --selftest
        if ($LASTEXITCODE -ne 0) { throw "Auto-test en echec" }
    }

    if ($Publish) {
        Write-Host "==> Publication dans $dist" -ForegroundColor Cyan
        if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
        dotnet publish "src\Rempart.Service\Rempart.Service.csproj" -c $Configuration -r win-x64 --self-contained false -o $dist -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication du service" }
        dotnet publish "src\Rempart.UI\Rempart.UI.csproj" -c $Configuration -r win-x64 --self-contained false -o $dist -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication de l'interface" }
        Copy-Item (Join-Path $root 'scripts\install.ps1') $dist -Force
        Copy-Item (Join-Path $root 'scripts\uninstall.ps1') $dist -Force

        # Base de signatures livree (telechargee au prealable par : Rempart.Service.exe --update-signatures)
        $sigCache = Join-Path $work 'signatures'
        if (Test-Path (Join-Path $sigCache 'signature-base.rybin')) {
            $sigDist = Join-Path $dist 'Signatures'
            New-Item -ItemType Directory -Force $sigDist | Out-Null
            Copy-Item (Join-Path $sigCache '*') $sigDist -Force
            Write-Host "==> Signatures incluses : $((Get-ChildItem $sigDist).Name -join ', ')" -ForegroundColor Cyan
        } else {
            Write-Host "==> Aucune signature en cache ($sigCache) : la distribution n'aura que les regles integrees." -ForegroundColor Yellow
        }

        Write-Host "==> Distribution prete : $dist" -ForegroundColor Green
    }
}
finally {
    Pop-Location
}

Write-Host "==> Termine. Binaires : $work\artifacts\bin" -ForegroundColor Green
