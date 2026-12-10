<#
  Rempart - compresse un dossier de version en zip + empreinte SHA-256.

  Utilise par scripts\package-release.ps1 et par la compilation signee (.github\workflows\release.yml),
  qui compresse le dossier APRES la signature SignPath.

  Produit dans -Destination :
    <Name>.zip           le dossier, sous un dossier racine <Name>/
    <Name>.zip.sha256    "<empreinte>  <Name>.zip"

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\zip-release.ps1 -Folder <dossier> -Name Rempart-0.1.0-win-x64 -Destination <dossier>
#>
param(
    [Parameter(Mandatory = $true)][string]$Folder,
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Destination
)

$ErrorActionPreference = 'Stop'
$Folder = (Resolve-Path $Folder).Path.TrimEnd('\')
New-Item -ItemType Directory -Force $Destination | Out-Null
$zip = Join-Path (Resolve-Path $Destination).Path "$Name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
if (Test-Path "$zip.sha256") { Remove-Item -Force "$zip.sha256" }

Write-Host "==> Compression : $zip" -ForegroundColor Cyan
# Entrees ecrites une par une avec des « / » : ZipFile.CreateFromDirectory de Windows PowerShell 5.1 met des « \ »,
# que certains outils d'extraction prennent pour une partie du nom de fichier.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$stream = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
$archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in Get-ChildItem $Folder -Recurse -File) {
        $entry = $Name + '/' + $file.FullName.Substring($Folder.Length + 1).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entry, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
}
finally { $archive.Dispose(); $stream.Dispose() }

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $Name.zip`n")
Write-Host ("==> Pret : {0} ({1:N1} Mo)" -f $zip, ((Get-Item $zip).Length / 1MB)) -ForegroundColor Green
Write-Host "    SHA-256 : $hash" -ForegroundColor Green
