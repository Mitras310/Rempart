<#
  Rempart - paquet de version telechargeable (zip pour GitHub Releases).

  Produit dans %LOCALAPPDATA%\Rempart\release (ou -OutputRoot) :
    Rempart-<version>-win-x64\      Rempart autonome (.NET embarque : rien a installer)
                                    + agents forges (RempartSentinelles.exe...), prets a etre signes avec le reste
                                    + Rempart.Setup.exe (desinstallation depuis Parametres > Applications)
                                    + Installer.cmd, Desinstaller.cmd, Apercu-sans-installer.cmd, LISEZ-MOI.txt, LICENSE
    Rempart-<version>-win-x64.zip   le meme dossier, compresse (sauf -NoZip)
    Rempart-<version>-win-x64.zip.sha256
    Rempart-<version>-Setup.exe     installateur complet : le zip embarque, version detectee, mise a jour (sauf -NoZip)
    Rempart-<version>-Setup.exe.sha256

  Le pilote noyau (signe pour les essais seulement) et le banc d'essai LabSim ne sont PAS inclus.

  Options :
    -SelfTest          auto-test du moteur sur les programmes publies
    -UpdateSignatures  telecharge d'abord la base de signatures. Les listes d'abuse.ch ne sont JAMAIS livrees (accord du
                       30/12/2026 : aucune redistribution) ; chacun les recoit d'abuse.ch avec "Mettre a jour les signatures"
    -NoZip             s'arrete au dossier (la compilation signee le compresse apres la signature SignPath)
    -OutputRoot        dossier de sortie

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1 -Version 0.1.0-preview
#>
param(
    [string]$Version = '0.1.0-preview',
    [switch]$SelfTest,
    [switch]$UpdateSignatures,
    [switch]$NoZip,
    [string]$OutputRoot
)

$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$') {
    throw "Version invalide : '$Version' (attendu : 1.2.3 ou 1.2.3-preview)"
}

$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:LOCALAPPDATA 'Rempart'
$mirror = Join-Path $work 'build-src'
$releaseRoot = if ($OutputRoot) { $OutputRoot } else { Join-Path $work 'release' }
$name = "Rempart-$Version-win-x64"
$out = Join-Path $releaseRoot $name
$zip = Join-Path $releaseRoot "$name.zip"
$sigCache = Join-Path $work 'signatures'

# Programme de Rempart lance avec une option et une duree maximale (jamais sans limite).
function Invoke-RempartTool([string]$Exe, [string[]]$Arguments, [int]$Seconds) {
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru
    $null = $p.Handle   # garde le code de sortie lisible une fois le programme termine
    if (-not $p.WaitForExit($Seconds * 1000)) {
        try { $p.Kill() } catch { }
        throw "$([IO.Path]::GetFileName($Exe)) $($Arguments -join ' ') : pas termine en $Seconds s"
    }
    $p.WaitForExit()
    return $p.ExitCode
}

Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo atomic-etape.ps1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources (robocopy $LASTEXITCODE)" }

New-Item -ItemType Directory -Force $releaseRoot | Out-Null
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
if (Test-Path $zip) { Remove-Item -Force $zip }
New-Item -ItemType Directory -Force $out | Out-Null

Push-Location $mirror
try {
    Write-Host "==> Publication autonome de Rempart $Version" -ForegroundColor Cyan
    # Meme version partout (fiches de version des programmes et des agents) : exige pour la signature SignPath.
    foreach ($proj in 'src\Rempart.Service\Rempart.Service.csproj', 'src\Rempart.UI\Rempart.UI.csproj') {
        dotnet publish $proj -c Release -r win-x64 --self-contained true -o $out -nologo -v minimal "-p:Version=$Version"
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication : $proj" }
    }

    # Programme de desinstallation : l'installateur sans paquet (.NET Framework 4.8 de Windows, quelques centaines de Ko).
    Write-Host "==> Programme de desinstallation (Rempart.Setup.exe)" -ForegroundColor Cyan
    $setupLite = Join-Path $work 'setup-lite'
    if (Test-Path $setupLite) { Remove-Item -Recurse -Force $setupLite }
    dotnet build src\Rempart.Setup\Rempart.Setup.csproj -c Release --no-incremental -o $setupLite -nologo -v minimal "-p:Version=$Version"
    if ($LASTEXITCODE -ne 0) { throw "Echec de compilation : Rempart.Setup" }
    Copy-Item (Join-Path $setupLite 'Rempart.Setup.exe') $out -Force
    Remove-Item -Recurse -Force $setupLite

    if ($SelfTest) {
        dotnet build src\Rempart.SelfTests\Rempart.SelfTests.csproj -c Release -nologo -v minimal "-p:Version=$Version"
        if ($LASTEXITCODE -ne 0) { throw "Echec de compilation : Rempart.SelfTests" }
    }
}
finally { Pop-Location }

$service = Join-Path $out 'Rempart.Service.exe'
if ($SelfTest) {
    # Essais a cote du programme livre le temps du controle, puis retires : ils ne partent jamais chez les gens.
    $selfTests = Join-Path $out 'Rempart.SelfTests.dll'
    Copy-Item (Join-Path $work 'artifacts\bin\Rempart.SelfTests\release\Rempart.SelfTests.dll') $selfTests -Force
    try {
        Write-Host "==> Auto-test du moteur" -ForegroundColor Cyan
        & $service --selftest
        if ($LASTEXITCODE -ne 0) { throw "Auto-test en echec" }
        if (Test-Path (Join-Path $sigCache 'signature-base.rybin')) {
            # Deuxieme passage sans les regles publiques, comme sur une machine neuve (GitHub) : un test ne doit pas dependre d'elles.
            Write-Host "==> Auto-test du moteur, sans les regles publiques" -ForegroundColor Cyan
            & $service --selftest --no-yara
            if ($LASTEXITCODE -ne 0) { throw "Auto-test en echec sans les regles publiques" }
        }
    }
    finally { Remove-Item -Force $selfTests }
    $code = Invoke-RempartTool (Join-Path $out 'Rempart.Setup.exe') @('--selftest') 120
    if ($code -ne 0) { throw "Auto-test de Rempart.Setup.exe en echec (rapport : $env:TEMP\Rempart-Setup-selftest.txt)" }
}

# Agents : copies du lanceur avec leur icone et leur nom. Forges ICI, avant la signature, pour etre signes avec le reste ;
# Rempart ne retouche jamais un programme signe (la forge pendant le fonctionnement reste reservee aux versions non signees).
Write-Host "==> Forge des agents" -ForegroundColor Cyan
$code = Invoke-RempartTool $service @('--forge-agents', '--dir', "`"$out`"") 120
if ($code -ne 0) { throw "Forge des agents en echec (code $code)" }
Get-ChildItem $out -Filter *.forge | Remove-Item -Force

if ($UpdateSignatures) {
    Write-Host "==> Telechargement de la base de signatures vers $sigCache" -ForegroundColor Cyan
    $sigArgs = @('--update-signatures', '--out', "`"$sigCache`"")
    $code = Invoke-RempartTool $service $sigArgs 900
    if ($code -ne 0) { throw "Telechargement des signatures en echec (code $code)" }
}

Get-ChildItem $out -Filter *.pdb | Remove-Item -Force
if (Get-ChildItem $out -Recurse -Filter 'Rempart.SelfTests*') { throw "Les essais internes ne doivent pas etre livres : $out" }
Copy-Item (Join-Path $root 'scripts\install.ps1'), (Join-Path $root 'scripts\uninstall.ps1'), (Join-Path $root 'LICENSE'), (Join-Path $root 'THIRD-PARTY-NOTICES.txt') $out -Force
Copy-Item (Join-Path $root 'scripts\release\*') $out -Force

if (Test-Path (Join-Path $sigCache 'signature-base.rybin')) {
    New-Item -ItemType Directory -Force (Join-Path $out 'Signatures') | Out-Null
    # Donnees brutes d'abuse.ch : jamais dans l'installateur. Le nom ET le contenu sont verifies.
    $abuse = 'ip-blocklist.txt', 'malwarebazaar-sha256.txt', 'abusech-servers.list'
    Copy-Item (Join-Path $sigCache '*') (Join-Path $out 'Signatures') -Exclude $abuse -Force
    $left = Get-ChildItem (Join-Path $out 'Signatures') -File | Where-Object {
        $abuse -contains $_.Name -or ($_.Extension -in '.txt', '.list', '.csv', '.tsv' -and (Select-String -LiteralPath $_.FullName -Pattern 'abuse\.ch' -Quiet)) }
    if ($left) { throw "Donnees d'abuse.ch dans le paquet, a ne pas distribuer : $($left.Name -join ', ')" }
    Write-Host "==> Signatures incluses (sans les listes d'abuse.ch)" -ForegroundColor Cyan
} else {
    Write-Host "==> Aucune signature en cache : ajouter -UpdateSignatures (ou lancer Rempart.Service.exe --update-signatures --out $sigCache)" -ForegroundColor Yellow
}

if ($env:GITHUB_OUTPUT) {
    Add-Content -Path $env:GITHUB_OUTPUT -Encoding ascii -Value @("name=$name", "folder=$out")
}

if ($NoZip) {
    Write-Host "==> Dossier pret (sans zip) : $out" -ForegroundColor Green
    return
}

& (Join-Path $PSScriptRoot 'zip-release.ps1') -Folder $out -Name $name -Destination $releaseRoot
& (Join-Path $PSScriptRoot 'build-setup.ps1') -Zip $zip -Version $Version -Destination $releaseRoot -SourceRoot $mirror
