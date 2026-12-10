<#
  Rempart - installateur complet Rempart-<version>-Setup.exe, a partir du zip de la version.

  L'installateur embarque le zip et son empreinte SHA-256 (verifiee avant toute copie sur le PC). Il detecte la version
  deja installee : installation, mise a jour, reparation, retour a une version plus ancienne ou desinstallation.

  Utilise par scripts\package-release.ps1 et par la compilation de version (.github\workflows\release.yml), apres la
  compression (donc apres la signature des programmes quand SignPath est configure).

  Produit dans -Destination :
    Rempart-<version>-Setup.exe
    Rempart-<version>-Setup.exe.sha256

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\build-setup.ps1 -Zip <Rempart-...-win-x64.zip> -Version 0.2.0-preview -Destination <dossier>
#>
param(
    [Parameter(Mandatory = $true)][string]$Zip,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Destination,
    # Sources a compiler (copie miroir hors de Documents en local ; le depot lui-meme sur GitHub).
    [string]$SourceRoot
)

$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$') {
    throw "Version invalide : '$Version' (attendu : 1.2.3 ou 1.2.3-preview)"
}

if (-not $SourceRoot) { $SourceRoot = Split-Path -Parent $PSScriptRoot }
$Zip = (Resolve-Path $Zip).Path
New-Item -ItemType Directory -Force $Destination | Out-Null
$Destination = (Resolve-Path $Destination).Path
$hash = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
$work = if ($env:RUNNER_TEMP) { Join-Path $env:RUNNER_TEMP 'rempart-setup' } else { Join-Path $env:LOCALAPPDATA 'Rempart\setup-full' }
if (Test-Path $work) { Remove-Item -Recurse -Force $work }

Write-Host "==> Installateur complet (paquet $([IO.Path]::GetFileName($Zip)), SHA-256 $hash)" -ForegroundColor Cyan
Push-Location $SourceRoot
try {
    dotnet build src\Rempart.Setup\Rempart.Setup.csproj -c Release --no-incremental -o $work -nologo -v minimal `
        "-p:Version=$Version" "-p:RempartPayload=$Zip" "-p:RempartPayloadSha256=$hash"
    if ($LASTEXITCODE -ne 0) { throw "Echec de compilation de l'installateur" }
}
finally { Pop-Location }

$name = "Rempart-$Version-Setup.exe"
$target = Join-Path $Destination $name
Copy-Item (Join-Path $work 'Rempart.Setup.exe') $target -Force
Remove-Item -Recurse -Force $work

# Auto-test de l'installateur lui-meme : versions, extraction, et empreinte du paquet embarque.
$p = Start-Process -FilePath $target -ArgumentList '--selftest' -NoNewWindow -PassThru
$null = $p.Handle
if (-not $p.WaitForExit(180000)) {
    try { $p.Kill() } catch { }
    throw "Auto-test de l'installateur : pas termine en 180 s"
}
$p.WaitForExit()
if ($p.ExitCode -ne 0) {
    throw "Auto-test de l'installateur en echec (rapport : $env:TEMP\Rempart-Setup-selftest.txt)"
}

$setupHash = (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$target.sha256", "$setupHash  $name`n")
Write-Host ("==> Pret : {0} ({1:N1} Mo)" -f $target, ((Get-Item $target).Length / 1MB)) -ForegroundColor Green
Write-Host "    SHA-256 : $setupHash" -ForegroundColor Green
