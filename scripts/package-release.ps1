<#
  Rempart - paquet de version telechargeable (zip pour GitHub Releases).

  Produit dans %LOCALAPPDATA%\Rempart\release :
    Rempart-<version>-win-x64\      Rempart autonome (.NET embarque : rien a installer)
                                    + Installer.cmd, Desinstaller.cmd, Apercu-sans-installer.cmd, LISEZ-MOI.txt, LICENSE
    Rempart-<version>-win-x64.zip   le meme dossier, compresse
    Rempart-<version>-win-x64.zip.sha256

  Le pilote noyau (signe pour les essais seulement) et le banc d'essai LabSim ne sont PAS inclus.

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1 -Version 0.1.0-preview
#>
param(
    [string]$Version = '0.1.0-preview',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:LOCALAPPDATA 'Rempart'
$mirror = Join-Path $work 'build-src'
$releaseRoot = Join-Path $work 'release'
$name = "Rempart-$Version-win-x64"
$out = Join-Path $releaseRoot $name
$zip = Join-Path $releaseRoot "$name.zip"

Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources (robocopy $LASTEXITCODE)" }

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
if (Test-Path $zip) { Remove-Item -Force $zip }
New-Item -ItemType Directory -Force $out | Out-Null

Push-Location $mirror
try {
    Write-Host "==> Publication autonome de Rempart $Version" -ForegroundColor Cyan
    foreach ($proj in 'src\Rempart.Service\Rempart.Service.csproj', 'src\Rempart.UI\Rempart.UI.csproj') {
        dotnet publish $proj -c Release -r win-x64 --self-contained true -o $out -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication : $proj" }
    }
}
finally { Pop-Location }

if ($SelfTest) {
    Write-Host "==> Auto-test du moteur" -ForegroundColor Cyan
    & (Join-Path $out 'Rempart.Service.exe') --selftest
    if ($LASTEXITCODE -ne 0) { throw "Auto-test en echec" }
}

Get-ChildItem $out -Filter *.pdb | Remove-Item -Force
Copy-Item (Join-Path $root 'scripts\install.ps1'), (Join-Path $root 'scripts\uninstall.ps1'), (Join-Path $root 'LICENSE') $out -Force
Copy-Item (Join-Path $root 'scripts\release\*') $out -Force

$sigCache = Join-Path $work 'signatures'
if (Test-Path (Join-Path $sigCache 'signature-base.rybin')) {
    New-Item -ItemType Directory -Force (Join-Path $out 'Signatures') | Out-Null
    Copy-Item (Join-Path $sigCache '*') (Join-Path $out 'Signatures') -Force
    Write-Host "==> Signatures incluses" -ForegroundColor Cyan
} else {
    Write-Host "==> Aucune signature en cache : lancer d'abord Rempart.Service.exe --update-signatures --out $sigCache" -ForegroundColor Yellow
}

Write-Host "==> Compression : $zip" -ForegroundColor Cyan
# Entrees ecrites une par une avec des « / » : ZipFile.CreateFromDirectory de Windows PowerShell 5.1 met des « \ »,
# que certains outils d'extraction prennent pour une partie du nom de fichier.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$stream = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
$archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in Get-ChildItem $out -Recurse -File) {
        $entry = $name + '/' + $file.FullName.Substring($out.Length + 1).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entry, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
}
finally { $archive.Dispose(); $stream.Dispose() }
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n")

Write-Host ("==> Pret : {0} ({1:N1} Mo)" -f $zip, ((Get-Item $zip).Length / 1MB)) -ForegroundColor Green
Write-Host "    SHA-256 : $hash" -ForegroundColor Green
