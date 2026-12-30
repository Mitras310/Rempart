<#
  Rempart - preparation du paquet pour la VM de test.

  Produit dans $Out (par defaut E:\RempartLab\to-vm) :
    Rempart\         Rempart autonome (.NET embarque : rien a installer dans la VM) + install.ps1
    LabSim\          banc d'essai inoffensif Rempart.LabSim.exe (fichier unique)
    setup-lab.ps1    a lancer dans la VM : copie locale + installation de Rempart
    lancer-tests.cmd a lancer dans la VM : execute tous les scenarios (en administrateur)
    SANS-PILOTE\     labo independant SANS pilote noyau (comme chez les utilisateurs) : setup + serie + rejeu
    GARDIEN\         test du gardien du reseau, SANS virus : programmes inoffensifs face a un faux Internet (VM debranchee)
    VRAIS-VIRUS\     test sur de VRAIS virus (lot MalwareBazaar), dans la VM ISOLEE uniquement : verification + test
    LISEZMOI.txt

  Usage (sur le PC hote) :
    powershell -ExecutionPolicy Bypass -File scripts\prepare-lab.ps1
    ... -Cible '20261222-205739:21,20261219-131311:51'   lot CIBLE : ces virus-la (test:numero) au lieu d'un lot neuf, pour
                                                          verifier des corrections en quelques minutes. Ce n'est pas une mesure.
#>
param([string]$Out = 'E:\RempartLab\to-vm', [string]$Cible = '')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Lot cible : lu dans les resultats des tests precedents, avant tout le reste (une erreur ici n'efface pas le paquet).
$targets = @()
if ($Cible) {
    foreach ($item in $Cible.Split(',')) {
        $test, $number = $item.Trim().Split(':')
        $list = Join-Path (Split-Path $Out -Parent) "sortie-vrais-virus\vrais-virus-$test\lot.tsv"
        if (-not (Test-Path $list)) { throw "Lot cible : $list introuvable" }
        $lines = @(Get-Content $list -Encoding UTF8)
        $header = $lines[0]
        $row = @($lines | Where-Object { $_ -match "^$number\t[0-9a-f]{64}\t" })
        if ($row.Count -ne 1) { throw "Lot cible : numero $number introuvable dans $list" }
        $targets += ($row[0] -replace '^\d+', "$($targets.Count + 1)")
    }
}
$mirror = Join-Path $env:LOCALAPPDATA 'Rempart\build-src'

Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo atomic-etape.ps1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources" }

# L'ancien paquet est mis de cote, jamais efface : des centaines de fichiers supprimes d'un coup ressemblent a un
# rancongiciel, et le Rempart installe sur ce PC met alors PowerShell en pause (vu le 23/12). A supprimer a la main.
if ((Test-Path $Out) -and @(Get-ChildItem $Out -Force).Count) {
    $aside = '{0}-ancien-{1:yyyyMMdd-HHmmss}' -f $Out.TrimEnd('\'), (Get-Date)
    Rename-Item $Out (Split-Path $aside -Leaf)
    Write-Host "==> Ancien paquet mis de cote : $aside" -ForegroundColor Cyan
}
New-Item -ItemType Directory -Force "$Out\Rempart", "$Out\LabSim" | Out-Null

Push-Location $mirror
try {
    Write-Host "==> Publication autonome de Rempart" -ForegroundColor Cyan
    foreach ($proj in 'src\Rempart.Service\Rempart.Service.csproj', 'src\Rempart.UI\Rempart.UI.csproj') {
        dotnet publish $proj -c Release -r win-x64 --self-contained true -o "$Out\Rempart" -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication : $proj" }
    }

    # Essais internes (--launch-check, --firewall-check...) : dans le paquet du labo seulement, jamais dans la version livree.
    dotnet build src\Rempart.SelfTests\Rempart.SelfTests.csproj -c Release -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de compilation : Rempart.SelfTests" }
    Copy-Item (Join-Path $env:LOCALAPPDATA 'Rempart\artifacts\bin\Rempart.SelfTests\release\Rempart.SelfTests.dll') "$Out\Rempart" -Force

    Write-Host "==> Publication du banc d'essai" -ForegroundColor Cyan
    dotnet publish 'tools\Rempart.LabSim\Rempart.LabSim.csproj' -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "$Out\LabSim" -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de publication du banc d'essai" }
    dotnet publish 'tools\Rempart.NetSim\Rempart.NetSim.csproj' -c Release -o "$Out\LabSim" -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de publication du programme d'imitation" }
}
finally { Pop-Location }

Copy-Item (Join-Path $root 'scripts\install.ps1') "$Out\Rempart" -Force
Copy-Item (Join-Path $root 'scripts\uninstall.ps1') "$Out\Rempart" -Force
Copy-Item (Join-Path $root 'docs\SENTINELLES.md') "$Out\SENTINELLES-mode-d-emploi.txt" -Force
Get-ChildItem "$Out\LabSim" -Filter *.pdb | Remove-Item -Force

# Base de signatures (regles YARA chiffrees + liste noire IP), si deja telechargee sur l'hote
$sigCache = Join-Path $env:LOCALAPPDATA 'Rempart\signatures'
if (Test-Path (Join-Path $sigCache 'signature-base.rybin')) {
    New-Item -ItemType Directory -Force "$Out\Rempart\Signatures" | Out-Null
    Copy-Item (Join-Path $sigCache '*') "$Out\Rempart\Signatures" -Force
    Write-Host "==> Signatures incluses dans le paquet du labo" -ForegroundColor Cyan
}

# Pilote noyau de test (compile et signe au prealable par scripts\build-driver.ps1)
$driverDist = Join-Path $env:LOCALAPPDATA 'Rempart\dist-driver'
if (Test-Path (Join-Path $driverDist 'rempartdrv.sys')) {
    New-Item -ItemType Directory -Force "$Out\Pilote" | Out-Null
    Copy-Item (Join-Path $driverDist '*') "$Out\Pilote" -Force
    Write-Host "==> Pilote noyau de test inclus (dossier Pilote)" -ForegroundColor Cyan
}

# ------------------------------------------------------------------ setup-lab.ps1 (execute DANS la VM)
@'
# Rempart - installation du labo DANS la VM de test.
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

$dst = 'C:\RempartLab'
Write-Host "==> Copie locale du labo dans $dst" -ForegroundColor Cyan
robocopy $PSScriptRoot $dst /MIR /XD resultats vv-lot vv-stock /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copie impossible" }

try { $mp = Get-MpComputerStatus } catch { $mp = $null }
if ($mp -and $mp.RealTimeProtectionEnabled) {
    Write-Host ""
    Write-Host "Windows Defender est actif dans cette VM." -ForegroundColor Yellow
    Write-Host "Pour mesurer Rempart SEUL, desactivez-le dans la VM uniquement :"
    Write-Host "  Securite Windows > Protection contre les virus et menaces > Gerer les parametres"
    Write-Host "  - Protection contre les falsifications : Desactive"
    Write-Host "  - Protection en temps reel : Desactive"
    Write-Host "Les tests fonctionnent aussi avec Defender actif (il pourrait intercepter certains scenarios avant Rempart)."
    Write-Host ""
}

# Pilote noyau deja installe dans cette VM : on le met a jour d'abord (le service s'arrete une seule fois).
if ((Get-Service RempartDrv -ErrorAction SilentlyContinue) -and (Test-Path "$dst\Pilote\install-driver.ps1")) {
    Write-Host "==> Mise a jour du pilote noyau" -ForegroundColor Cyan
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$dst\Pilote\install-driver.ps1" -NoPrompt
}

Write-Host "==> Installation de Rempart" -ForegroundColor Cyan
& powershell -NoProfile -ExecutionPolicy Bypass -File "$dst\Rempart\install.ps1"

# Pilote noyau deja installe (install-driver.ps1) : il ne redemarre pas tout seul avec la VM, on le charge ici.
if (Get-Service RempartDrv -ErrorAction SilentlyContinue) {
    if (-not ((& fltmc filters) -match 'RempartDrv')) {
        Write-Host "==> Chargement du pilote noyau Rempart" -ForegroundColor Cyan
        & fltmc load RempartDrv | Out-Null
    }
    if ((& fltmc filters) -match 'RempartDrv') {
        Write-Host "    Pilote noyau charge (connexion du service sous 15 secondes)." -ForegroundColor Green
    } else {
        Write-Host "    Pilote noyau non charge : relancez C:\RempartLab\Pilote\install-driver.ps1" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "Labo pret. Conseil : prenez un instantane VirtualBox '02 - Labo pret', puis lancez lancer-tests.cmd." -ForegroundColor Green
Read-Host "Appuyez sur Entree pour fermer" | Out-Null
'@ | Set-Content -Path "$Out\setup-lab.ps1" -Encoding ASCII

# ------------------------------------------------------------------ lancer-tests.cmd (execute DANS la VM)
@'
@echo off
rem Rempart - lance tous les scenarios du banc d'essai (inoffensifs) en administrateur.
if not exist "C:\RempartLab\LabSim\Rempart.LabSim.exe" (
  echo Lancez d'abord setup-lab.ps1 ^(clic droit ^> Executer avec PowerShell^).
  pause
  exit /b 1
)
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\lancer-tests.ps1'"
'@ | Set-Content -Path "$Out\lancer-tests.cmd" -Encoding ASCII

# ------------------------------------------------------------------ lancer-tests.ps1 (execute DANS la VM, en administrateur)
@'
# Rempart - serie de tests + copie des journaux COMPLETS de Rempart (meme si le banc d'essai est arrete brutalement).

# Pilote noyau installe mais pas charge (il ne demarre pas tout seul apres un redemarrage de la VM) : on le charge.
if (Get-Service RempartDrv -ErrorAction SilentlyContinue) {
    $loaded = (& fltmc filters) -match 'RempartDrv'
    if (-not $loaded) {
        Write-Host "Chargement du pilote noyau Rempart..." -ForegroundColor Cyan
        & fltmc load RempartDrv | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Pilote charge : attente de la connexion du service (20 s)..." -ForegroundColor Cyan
            Start-Sleep -Seconds 20
        } else {
            Write-Host "Chargement impossible (code $LASTEXITCODE) : les tests continuent sans pilote." -ForegroundColor Yellow
        }
    }
}

& 'C:\RempartLab\LabSim\Rempart.LabSim.exe'
$code = $LASTEXITCODE
Start-Sleep -Seconds 3   # laisse Rempart finir d'ecrire son journal (reaction en cours au moment de l'arret)
$dest = if (Test-Path 'S:\') { 'S:\' } else { 'C:\RempartLab\LabSim\results' }
if (-not (Test-Path $dest)) { New-Item -ItemType Directory -Force $dest | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logs = 'C:\ProgramData\Rempart\Logs'
$files = @("activity-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd')).jsonl", "service-$(Get-Date -Format 'yyyyMMdd').log")
foreach ($f in $files) {
    $src = Join-Path $logs $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $dest "complet-$stamp-$f") -Force }
}
Write-Host ""
if ($code -ne 0 -and $code -ne 1) {
    Write-Host ("Le banc d'essai s'est arrete anormalement (code 0x{0:X8})." -f $code) -ForegroundColor Yellow
}
Write-Host "Journaux complets de Rempart copies dans $dest" -ForegroundColor Cyan
'@ | Set-Content -Path "$Out\lancer-tests.ps1" -Encoding ASCII

# ------------------------------------------------------------------ collecter-journaux (execute DANS la VM, apres des tests externes)
@'
# Rempart - copie des journaux COMPLETS de Rempart dans le dossier de resultats (S:), pour analyse sur le PC hote.
# A lancer apres une serie de tests externes (par exemple Atomic Red Team), AVANT de restaurer l'instantane de la VM.
param([string]$Note = '')
$dest = if (Test-Path 'S:\') { 'S:\' } else { 'C:\RempartLab\LabSim\results' }
if (-not (Test-Path $dest)) { New-Item -ItemType Directory -Force $dest | Out-Null }
Start-Sleep -Seconds 3
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logs = 'C:\ProgramData\Rempart\Logs'
$count = 0
foreach ($f in Get-ChildItem $logs -File | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-1) }) {
    Copy-Item $f.FullName (Join-Path $dest "externe-$stamp-$($f.Name)") -Force
    $count++
}
$info = @(
    "Collecte du $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') (heure de la VM) - $env:COMPUTERNAME",
    "Pilote noyau : $(if ((& sc.exe query RempartDrv 2>$null) -match 'RUNNING') { 'charge' } elseif (Get-Service RempartDrv -ErrorAction SilentlyContinue) { 'installe mais non charge' } else { 'non installe' })",
    "Note : $Note"
)
$info | Set-Content -Path (Join-Path $dest "externe-$stamp-infos.txt") -Encoding UTF8
Write-Host "$count journal(aux) de Rempart copie(s) dans $dest (prefixe externe-$stamp)." -ForegroundColor Cyan
Write-Host "Indiquez a Claude les tests lances et leur heure approximative." -ForegroundColor Cyan
'@ | Set-Content -Path "$Out\collecter-journaux.ps1" -Encoding ASCII

@'
@echo off
rem Rempart - copie des journaux complets de Rempart dans S: (apres des tests externes).
powershell -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0collecter-journaux.ps1"
'@ | Set-Content -Path "$Out\collecter-journaux.cmd" -Encoding ASCII

# ------------------------------------------------------------------ verifier-parefeu (execute DANS la VM)
@'
# Rempart - essai reel du pare-feu : pose de vrais filtres quelques secondes, verifie leur effet, puis les retire.
$dest = if (Test-Path 'S:\') { 'S:\' } else { 'C:\RempartLab\LabSim\results' }
if (-not (Test-Path $dest)) { New-Item -ItemType Directory -Force $dest | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $dest "parefeu-$stamp.txt"
$exe = 'C:\Program Files\Rempart\Rempart.Service.exe'
if (-not (Test-Path $exe)) { Write-Host 'Rempart n est pas installe dans cette VM.' -ForegroundColor Red; return }
[Console]::OutputEncoding = [Text.Encoding]::UTF8
& $exe --firewall-check | Tee-Object -Variable lines
$code = $LASTEXITCODE
@($lines) + "" + "Code de sortie : $code" | Set-Content $out -Encoding UTF8

# La notification elle-meme, avec le Rempart installe : une adresse de sa liste noire est demandee une fois, sur un port sans
# interet (9). Seulement si l essai ci-dessus prouve que le blocage marche : rien ne quitte alors la VM.
$list = 'C:\ProgramData\Rempart\Signatures\ip-blocklist.txt', 'C:\Program Files\Rempart\Signatures\ip-blocklist.txt' | Where-Object { Test-Path $_ } | Select-Object -First 1
$ip = if ($list) { Get-Content $list | ForEach-Object { ($_ -split '[#;\s]')[0] } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } | Select-Object -First 1 }
$proof = 'PAS FAIT : ' + $(if ($code -ne 0) { 'l essai du pare-feu a echoue' } else { 'liste noire introuvable' })
if ($code -eq 0 -and $ip) {
    Write-Host ""
    Write-Host 'Regarde en bas a droite de l ecran : une notification rouge doit apparaitre.' -ForegroundColor Yellow
    $null = Test-NetConnection -ComputerName $ip -Port 9 -InformationLevel Quiet -WarningAction SilentlyContinue
    $proof = 'NON : refus absent de l activite de Rempart'
    $log = "C:\ProgramData\Rempart\Logs\activity-$(Get-Date -Format yyyyMMdd).jsonl"
    for ($i = 0; $i -lt 20; $i++) {
        if ((Test-Path $log) -and (Select-String -Path $log -SimpleMatch $ip -Quiet)) { $proof = 'OUI : refus note dans l activite de Rempart'; break }
        Start-Sleep -Seconds 1
    }
}
Write-Host "Adresse dangereuse, Rempart installe : $proof"
"", "Adresse dangereuse, Rempart installe : $proof", "", "===== Gestionnaire des taches =====" | Add-Content $out -Encoding UTF8
Write-Host ""
Write-Host "Mesures du gestionnaire des taches (10 secondes)..." -ForegroundColor Cyan
& $exe --monitor-check | Add-Content $out -Encoding UTF8
Write-Host "Termine. Resultat : $out" -ForegroundColor Green
'@ | Set-Content -Path "$Out\verifier-parefeu.ps1" -Encoding ASCII

@'
@echo off
rem Rempart - essai reel du pare-feu (VM de test), en administrateur.
copy /y "%~dp0verifier-parefeu.ps1" "C:\RempartLab\" >nul 2>&1
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\verifier-parefeu.ps1'"
'@ | Set-Content -Path "$Out\verifier-parefeu.cmd" -Encoding ASCII

# ------------------------------------------------------------------ lanceur Atomic Red Team intelligent (execute DANS la VM)
# Les scripts contiennent des accents : UTF-8 AVEC BOM, sinon Windows PowerShell 5.1 les lit mal.
$bom = New-Object System.Text.UTF8Encoding($true)
foreach ($name in 'lancer-atomic.ps1', 'atomic-etape.ps1', 'garde-atomic.ps1', 'tout-tester.ps1', 'outils-labo.ps1', 'vrais-virus.ps1') {
    $file = Join-Path $root "scripts\lab\$name"
    if ($name -eq 'atomic-etape.ps1' -and -not (Test-Path $file)) {
        Write-Host "   $name absent (mis en quarantaine sur ce PC) : les tests Atomic ne marcheront pas, les autres oui." -ForegroundColor Yellow
        continue
    }
    $text = [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $Out $name), $text, $bom)
}

# Labo automatique : la partie qui tourne dans la VM, lancee par scripts\lab\labo-auto.ps1 (sur le PC).
$autoVm = Join-Path $root 'scripts\lab\auto-vm.ps1'
if (Test-Path $autoVm) {
    New-Item -ItemType Directory -Force "$Out\AUTO" | Out-Null
    [IO.File]::WriteAllText("$Out\AUTO\auto-vm.ps1", [IO.File]::ReadAllText($autoVm, [Text.Encoding]::UTF8), $bom)
    foreach ($m in 'ESSAI', 'VIRUS') {
        "@echo off`r`nrem Rempart - labo automatique (VM de test uniquement), lance par le PC.`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0auto-vm.ps1`" -Mode $m %*" |
            Set-Content -Path "$Out\AUTO\$m.cmd" -Encoding ASCII
    }
}
else { Write-Host '   auto-vm.ps1 absent : paquet sans labo automatique.' -ForegroundColor Yellow }
# Collecte pour l'entrainement : la partie qui tourne dans la VM, lancee par scripts\lab\collecte-auto.ps1 (sur le PC).
[IO.File]::WriteAllText("$Out\AUTO\collecte-vm.ps1", [IO.File]::ReadAllText((Join-Path $root 'scripts\lab\collecte-vm.ps1'), [Text.Encoding]::UTF8), $bom)
"@echo off`r`nrem Rempart - collecte pour l'entrainement (VM de test uniquement), lancee par le PC.`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0collecte-vm.ps1`" %*" |
    Set-Content -Path "$Out\AUTO\COLLECTE.cmd" -Encoding ASCII
Copy-Item (Join-Path $root 'scripts\lab\atomic-berceaux.txt') (Join-Path $Out 'atomic-berceaux.txt') -Force

@'
@echo off
rem Rempart - lanceur Atomic Red Team intelligent (VM de test uniquement), en administrateur.
rem Double-clic : demande la technique. Ou : lancer-atomic.cmd T1055
if not exist "C:\RempartLab\lancer-atomic.ps1" (
  echo Lancez d'abord setup-lab.ps1 ^(clic droit ^> Executer avec PowerShell^).
  pause
  exit /b 1
)
if /i not "%~dp0"=="C:\RempartLab\" (
  copy /y "%~dp0lancer-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-etape.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-berceaux.txt" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0outils-labo.ps1" "C:\RempartLab\" >nul 2>&1
)
rem Le garde demarre le lanceur et le surveille : si tout se fige, il propose "Passer au test suivant".
if "%~1"=="" (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\garde-atomic.ps1'"
) else (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\garde-atomic.ps1','-Techniques','%~1'"
)
'@ | Set-Content -Path "$Out\lancer-atomic.cmd" -Encoding ASCII

@'
@echo off
rem Rempart - TOUS les tests en une seule fois (VM de test uniquement), en administrateur.
rem Double-clic : une seule question (profil Complet par defaut). Ou : tout-tester.cmd essentiel
if not exist "C:\RempartLab\LabSim\Rempart.LabSim.exe" (
  echo Lancez d'abord setup-lab.ps1 ^(clic droit ^> Executer avec PowerShell^).
  pause
  exit /b 1
)
if /i not "%~dp0"=="C:\RempartLab\" (
  copy /y "%~dp0tout-tester.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0lancer-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-etape.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-berceaux.txt" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0outils-labo.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0LabSim\Rempart.LabSim.exe" "C:\RempartLab\LabSim\" >nul 2>&1
)
if "%~1"=="" (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1'"
) else (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1','-Profil','%~1'"
)
'@ | Set-Content -Path "$Out\tout-tester.cmd" -Encoding ASCII

@'
@echo off
rem Rempart - rejoue SEULEMENT les tests rates de la derniere serie (VM de test uniquement), en administrateur.
rem Quelques minutes au lieu de 3 h. Relance apres un rejeu : ne refait que ce qui reste a refaire.
if not exist "C:\RempartLab\LabSim\Rempart.LabSim.exe" (
  echo Lancez d'abord setup-lab.ps1 ^(clic droit ^> Executer avec PowerShell^).
  pause
  exit /b 1
)
if /i not "%~dp0"=="C:\RempartLab\" (
  copy /y "%~dp0tout-tester.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0lancer-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-etape.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0atomic-berceaux.txt" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0outils-labo.ps1" "C:\RempartLab\" >nul 2>&1
)
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1','-Rejouer'"
'@ | Set-Content -Path "$Out\rejouer-rates.cmd" -Encoding ASCII

# ------------------------------------------------------------------ LABO SANS PILOTE (dossier a part, execute DANS la VM)
# Rempart tel que les utilisateurs l'installent : le pilote noyau de test (signe pour la VM seulement) est retire.
New-Item -ItemType Directory -Force "$Out\SANS-PILOTE" | Out-Null

@'
# Rempart - installation du labo SANS PILOTE dans la VM de test : Rempart tel que les utilisateurs l'installent.
#   1. copie le labo dans C:\RempartLab ;
#   2. arrete Rempart (maintenance) et retire le pilote noyau de test s'il y est (les utilisateurs ne l'auront pas) ;
#   3. installe Rempart et verifie que c'est bien la version du paquet ;
#   4. verifie en quelques secondes que les programmes tres brefs sont bien vus sans pilote.
param([switch]$Copie, [switch]$Auto)   # -Copie : labo deja copie dans C:\RempartLab (relance en administrateur) ; -Auto : aucune question
$ErrorActionPreference = 'Stop'
$dst = 'C:\RempartLab'
$self = Join-Path $dst 'SANS-PILOTE\setup-lab-sans-pilote.ps1'

function Get-PackageStamp([string]$Root) {
    $f = Join-Path $Root 'paquet.txt'
    if (Test-Path $f) { "$(Get-Content $f -TotalCount 1)".Trim() } else { '' }
}

function Copy-Lab {
    $src = Split-Path -Parent $PSScriptRoot
    if ($src.TrimEnd('\') -ieq $dst) {
        # Lance depuis la copie locale : si un paquet plus recent est visible (dossier partage R:), c'est lui qu'on installe.
        $best = Get-PackageStamp $dst
        $newer = $null
        foreach ($drive in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
            $root = "$($drive.Root)"
            if (-not $root -or $root.TrimEnd('\') -ieq 'C:') { continue }
            try {
                if ((Test-Path (Join-Path $root 'SANS-PILOTE\setup-lab-sans-pilote.ps1')) -and (Test-Path (Join-Path $root 'Rempart\install.ps1'))) {
                    $stamp = Get-PackageStamp $root
                    if ($stamp -and $stamp -gt $best) { $best = $stamp; $newer = $root.TrimEnd('\') }
                }
            } catch { }
        }
        if (-not $newer) {
            Write-Host "==> Labo deja copie dans $dst (paquet du $(Get-PackageStamp $dst))" -ForegroundColor Cyan
            return
        }
        Write-Host "==> Paquet plus recent dans $newer (du $best) : il remplace la copie locale" -ForegroundColor Yellow
        $src = $newer
    }
    # Garde-fou : la copie remplace tout C:\RempartLab, seulement depuis un paquet complet (jamais depuis un dossier SANS-PILOTE isole).
    if (-not (Test-Path (Join-Path $src 'Rempart\install.ps1')) -or -not (Test-Path (Join-Path $src 'tout-tester.ps1'))) {
        throw "Paquet incomplet autour de $PSScriptRoot : lancez 1-installer-labo-sans-pilote.cmd depuis le dossier SANS-PILOTE du paquet complet (dossier partage)."
    }
    Write-Host "==> Copie locale du labo dans $dst" -ForegroundColor Cyan
    # vv-lot / vv-stock : echantillons du labo VRAIS-VIRUS deja telecharges (masques) ; une reinstallation ne les efface pas.
    robocopy $src $dst /MIR /XD resultats vv-lot vv-stock /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copie impossible depuis $src" }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Copie d'abord (le dossier partage n'est pas toujours visible en administrateur), puis relance de la copie locale.
    Copy-Lab
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$self`"", '-Copie')
    exit 0
}

function Stop-Setup([string]$Message) {
    Write-Host ""
    Write-Host $Message -ForegroundColor Red
    if ($Auto) { Set-Content -Path (Join-Path $dst 'AUTO\raison.txt') -Value $Message -Encoding UTF8 -ErrorAction SilentlyContinue }
    if (-not $Auto) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
    exit 1
}

trap {
    Stop-Setup "ERREUR : $_"
}

Write-Host ""
Write-Host "   Rempart - labo SANS PILOTE (comme chez les utilisateurs)" -ForegroundColor Green
Write-Host ""
if (-not $Copie) { Copy-Lab }

try { $mp = Get-MpComputerStatus } catch { $mp = $null }
if ($mp -and $mp.RealTimeProtectionEnabled) {
    Write-Host "Windows Defender est actif dans cette VM. Avant la serie, coupez-le dans la VM uniquement :" -ForegroundColor Yellow
    Write-Host "  Securite Windows > Protection contre les virus et menaces > Gerer les parametres > Protection en temps reel : Desactive"
    Write-Host ""
}

function Stop-RempartService {
    # Rempart (forteresse) refuse l'ordre d'arret : il s'arrete lui-meme, apres accord de l'utilisateur dans sa propre fenetre.
    $svc = Get-Service -Name 'Rempart' -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
    if ($svc.CanStop) {
        Stop-Service -Name 'Rempart' -Force -ErrorAction SilentlyContinue
    }
    else {
        $ui = Join-Path $env:ProgramFiles 'Rempart\Rempart.exe'
        if (-not (Test-Path $ui)) { return $false }
        Write-Host "    -> Rempart se protege : acceptez la maintenance dans SA fenetre." -ForegroundColor Yellow
        $p = Start-Process -FilePath $ui -ArgumentList '--maintenance' -PassThru -Wait
        if ($p.ExitCode -eq 1) { Write-Host "    Maintenance refusee." -ForegroundColor Red; return $false }
    }
    for ($i = 0; $i -lt 60; $i++) {
        if ((Get-Service -Name 'Rempart' -ErrorAction SilentlyContinue).Status -eq 'Stopped') { Start-Sleep -Seconds 1; return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

# Rempart deja installe : arrete AVANT tout le reste. Encore actif, il jugerait l'installation elle-meme comme une attaque
# contre lui (arret de son service, remplacement de ses fichiers) et l'arreterait des son lancement, sans un mot.
if (Get-Service Rempart -ErrorAction SilentlyContinue) {
    Write-Host "==> Arret de la version installee de Rempart (maintenance)" -ForegroundColor Cyan
    if (-not (Stop-RempartService)) { Stop-Setup "Rempart n'a pas pu etre arrete : relancez ce script et acceptez la maintenance dans la fenetre de Rempart." }
    Write-Host "    Rempart arrete." -ForegroundColor Green
}

# Pilote noyau de test : retire de cette VM (il ne sert qu'aux tests AVEC pilote).
if (Get-Service RempartDrv -ErrorAction SilentlyContinue) {
    Write-Host "==> Retrait du pilote noyau de test (les utilisateurs ne l'auront pas)" -ForegroundColor Cyan
    Write-Host "    Pour revenir plus tard aux tests AVEC pilote : C:\RempartLab\Pilote\install-driver.ps1" -ForegroundColor Gray
    & fltmc unload RempartDrv 2>$null | Out-Null
    & sc.exe delete RempartDrv | Out-Null
    Start-Sleep -Seconds 1
    Remove-Item (Join-Path $env:SystemRoot 'System32\drivers\rempartdrv.sys') -Force -ErrorAction SilentlyContinue
    if ((& fltmc filters) -match 'RempartDrv') { Stop-Setup "Le pilote est encore charge : redemarrez la VM, puis relancez ce script." }
    Write-Host "    Pilote retire." -ForegroundColor Green
}
else {
    Write-Host "==> Pilote noyau : absent de la VM (rien a retirer)" -ForegroundColor Cyan
}

Write-Host "==> Installation de Rempart" -ForegroundColor Cyan
$options = @(if ($Auto) { '-NoPrompt' })   # @( ) indispensable : un tableau d'un seul mot redevient un mot, que PowerShell passe lettre par lettre
& powershell -NoProfile -ExecutionPolicy Bypass -File "$dst\Rempart\install.ps1" @options
$installCode = $LASTEXITCODE

# C'est bien la version du paquet qui est installee ? (sinon le controle mesurerait l'ancienne, ou la lancerait comme service)
$installed = Join-Path $env:ProgramFiles 'Rempart\Rempart.Service.dll'
$packaged = Join-Path $dst 'Rempart\Rempart.Service.dll'
$same = (Test-Path $installed) -and ((Get-FileHash $installed).Hash -eq (Get-FileHash $packaged).Hash)
if (-not $same) {
    Stop-Setup ("L'installation de Rempart ne s'est pas faite (code $installCode) : la version installee n'est pas celle du paquet." +
        "`nRelancez 1-installer-labo-sans-pilote.cmd. Si cela se repete, envoyez a Claude une capture de cette fenetre.")
}

Write-Host "==> Demarrage de la protection (30 secondes)..." -ForegroundColor Cyan
for ($i = 0; $i -lt 60 -and (Get-Service Rempart -ErrorAction SilentlyContinue).Status -ne 'Running'; $i++) { Start-Sleep -Seconds 1 }
if ((Get-Service Rempart -ErrorAction SilentlyContinue).Status -ne 'Running') { Stop-Setup "Le service Rempart ne demarre pas : journal dans C:\ProgramData\Rempart\Logs." }
Start-Sleep -Seconds 30

# Dossier des resultats : S:\ (dossier partage) s'il existe. Jamais New-Item sur une racine de lecteur (refuse par PowerShell 5.1).
$dest = if (Test-Path 'S:\') { 'S:\' } else { Join-Path $dst 'resultats' }
if (-not (Test-Path $dest)) { New-Item -ItemType Directory -Force $dest | Out-Null }
$out = Join-Path $dest ("controle-sans-pilote-{0:yyyyMMdd-HHmmss}.txt" -f (Get-Date))

Write-Host "==> Controle des lancements sans pilote (quelques secondes)" -ForegroundColor Cyan
$exe = Join-Path $env:ProgramFiles 'Rempart\Rempart.Service.exe'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$cp = Start-Process -FilePath $exe -ArgumentList '--launch-check' -NoNewWindow -RedirectStandardOutput $out -PassThru
$null = $cp.Handle   # garde le code de sortie lisible apres la fin du processus
if (-not $cp.WaitForExit(90000)) {
    try { $cp.Kill() } catch { }
    Stop-Setup "Le controle ne finissait pas (90 s) : envoyez $out a Claude."
}
$lines = @(Get-Content $out -Encoding UTF8 -ErrorAction SilentlyContinue)
$lines | ForEach-Object { Write-Host $_ }
$ok = $cp.ExitCode -eq 0 -and [bool]($lines | Where-Object { $_ -match 'R\S{1,3}SULTAT : OK' })
Write-Host ""
$ver = (Get-Item (Join-Path $env:ProgramFiles 'Rempart\Rempart.Service.exe')).VersionInfo.ProductVersion
Write-Host ("Rempart installe : version {0}, paquet prepare le {1}" -f $ver, (Get-PackageStamp $dst)) -ForegroundColor Yellow
Write-Host "(verifiez que cette date est celle que Claude vous a donnee : sinon, le dossier partage R: pointe vers un ancien paquet)" -ForegroundColor Yellow
if ($ok) {
    Write-Host "Labo SANS PILOTE pret (controle : $out)." -ForegroundColor Green
    Write-Host "Ensuite : instantane VirtualBox '04 - Labo sans pilote', Defender coupe, sentinelles au repos," -ForegroundColor Green
    Write-Host "puis double-clic sur SANS-PILOTE\2-tout-tester-sans-pilote.cmd." -ForegroundColor Green
}
else {
    Write-Host "Controle en ECHEC (code $($cp.ExitCode)) : envoyez $out a Claude AVANT de lancer la serie." -ForegroundColor Red
}
if ($Auto) { exit $(if ($ok) { 0 } else { 3 }) }
Read-Host "Appuyez sur Entree pour fermer" | Out-Null
'@ | Set-Content -Path "$Out\SANS-PILOTE\setup-lab-sans-pilote.ps1" -Encoding ASCII

@'
@echo off
rem Rempart - labo SANS PILOTE (VM de test uniquement) : retire le pilote de test, installe Rempart, verifie les lancements.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-lab-sans-pilote.ps1"
'@ | Set-Content -Path "$Out\SANS-PILOTE\1-installer-labo-sans-pilote.cmd" -Encoding ASCII

foreach ($entry in @(
        @{ Name = '2-tout-tester-sans-pilote.cmd'; Note = 'TOUS les tests SANS PILOTE (comme chez les utilisateurs)'; Args = "'-SansPilote'" },
        @{ Name = '3-rejouer-rates-sans-pilote.cmd'; Note = 'rejoue SEULEMENT les tests rates de la derniere serie SANS PILOTE'; Args = "'-Rejouer','-SansPilote'" })) {
    $profilArgs = $entry.Args -replace "^'-SansPilote'$", "'-Profil','%~1','-SansPilote'"
    $lines = @(
        '@echo off'
        "rem Rempart - $($entry.Note), en administrateur. VM de test uniquement."
        'if not exist "C:\RempartLab\LabSim\Rempart.LabSim.exe" ('
        '  echo Lancez d''abord 1-installer-labo-sans-pilote.cmd.'
        '  pause'
        '  exit /b 1'
        ')'
        'if /i not "%~dp0"=="C:\RempartLab\SANS-PILOTE\" ('
        '  copy /y "%~dp0..\tout-tester.ps1" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\lancer-atomic.ps1" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\atomic-etape.ps1" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\atomic-berceaux.txt" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\outils-labo.ps1" "C:\RempartLab\" >nul 2>&1'
        '  copy /y "%~dp0..\LabSim\Rempart.LabSim.exe" "C:\RempartLab\LabSim\" >nul 2>&1'
        ')'
    )
    if ($entry.Name -like '2-*') {
        $lines += @(
            'if "%~1"=="" ('
            "  powershell -NoProfile -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1',$($entry.Args)`""
            ') else ('
            "  powershell -NoProfile -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1',$profilArgs`""
            ')'
        )
    }
    else {
        $lines += "powershell -NoProfile -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1',$($entry.Args)`""
    }
    $lines | Set-Content -Path (Join-Path "$Out\SANS-PILOTE" $entry.Name) -Encoding ASCII
}

@'
REMPART - LABO SANS PILOTE (a utiliser UNIQUEMENT dans la machine virtuelle)

POURQUOI : les utilisateurs n'auront PAS le pilote noyau de test (il n'est signe que pour la VM). Ce labo mesure Rempart
exactement comme il sera installe chez eux. Sans pilote, Rempart juge chaque lancement d'apres la ligne de commande que
Windows fige a la creation du programme : meme un programme qui ne vit que quelques millisecondes est vu.

1. (conseille) Instantane VirtualBox avant de commencer.
2. Double-clic sur 1-installer-labo-sans-pilote.cmd (acceptez la demande d'administrateur). Il :
     - copie le labo dans C:\RempartLab ;
     - arrete la version de Rempart deja installee : acceptez la fenetre "Maintenance de Rempart" qui s'ouvre ;
     - retire le pilote de test de la VM s'il y est ;
     - installe Rempart (repondez a la question sur l'Acces controle aux dossiers, puis Entree) et verifie que c'est
       bien la version du paquet ;
     - verifie en quelques secondes que les programmes tres brefs sont bien vus sans pilote.
   A la fin, il doit afficher "RESULTAT : OK". Sinon, envoyez a Claude le fichier controle-sans-pilote-<date>.txt
   (dans S:\) AVANT de lancer la serie.
3. Instantane VirtualBox "04 - Labo sans pilote".
4. Avant la serie : protection en temps reel de Defender coupee dans la VM (Securite Windows), sentinelles au repos,
   Rempart en mode Automatique.
5. Double-clic sur 2-tout-tester-sans-pilote.cmd : la meme serie que tout-tester.cmd (environ 3 h), 100 % autonome.
   Elle refait le controle au depart et s'arrete d'elle-meme si le pilote est encore charge.
   Resultat : S:\complet-sans-pilote-<date>\RAPPORT-GLOBAL.txt
6. S'il reste des tests a refaire : 3-rejouer-rates-sans-pilote.cmd (quelques minutes). Il ne reprend que les series
   SANS pilote (et rejouer-rates.cmd, a la racine, seulement celles AVEC pilote).

REVENIR AUX TESTS AVEC PILOTE : C:\RempartLab\Pilote\install-driver.ps1 (clic droit > Executer avec PowerShell),
puis tout-tester.cmd a la racine du paquet. Ou restaurez un instantane d'avant ce labo.
'@ | Set-Content -Path "$Out\SANS-PILOTE\LISEZMOI.txt" -Encoding ASCII

# ------------------------------------------------------------------ GARDIEN : gardien du reseau, sans aucun virus
New-Item -ItemType Directory -Force "$Out\GARDIEN" | Out-Null
@(
    '@echo off'
    'rem Rempart - test du gardien du reseau (programmes inoffensifs, faux Internet), en administrateur.'
    'if not exist "C:\RempartLab\LabSim\Rempart.NetSim.exe" ('
    '  echo Lancez d''abord SANS-PILOTE\1-installer-labo-sans-pilote.cmd.'
    '  pause'
    '  exit /b 1'
    ')'
    'rem Lance depuis le dossier partage : on prend d''abord la derniere version du programme de test.'
    'if /i not "%~d0"=="C:" ('
    '  copy /y "%~dp0..\LabSim\Rempart.LabSim.exe" "C:\RempartLab\LabSim\" >nul'
    '  if errorlevel 1 ('
    '    echo Ferme d''abord l''ancienne fenetre du test, puis relance ce fichier.'
    '    pause'
    '    exit /b 1'
    '  )'
    '  copy /y "%~dp0..\LabSim\Rempart.NetSim.exe" "C:\RempartLab\LabSim\" >nul'
    ')'
    'powershell -NoProfile -Command "Start-Process C:\RempartLab\LabSim\Rempart.LabSim.exe -Verb RunAs -ArgumentList gardien"'
) | Set-Content -Path "$Out\GARDIEN\1-tester-gardien.cmd" -Encoding ASCII
@'
REMPART - TEST DU GARDIEN DU RESEAU (dans la machine virtuelle, SANS AUCUN VIRUS, environ 8 minutes)

LE PRINCIPE : la VM est debranchee d'Internet. A l'interieur, un "faux Internet" repond a la place des vrais sites : rien ne
peut sortir. Quatorze petits programmes INOFFENSIFS tournent alors ensemble. Neuf imitent les habitudes d'un virus (rappeler son
serveur, envoyer des donnees, miner...), cinq celles d'un logiciel honnete (jeu, mise a jour, sauvegarde...). Le gardien doit
reperer les neuf premiers et laisser les autres tranquilles.

 1. VirtualBox : Instantanes > ton instantane habituel > Restaurer (decoche "Creer un instantane de l'etat actuel"), puis
    demarre la VM. Rien a changer dans la configuration.
 2. Double-clic sur R:\SANS-PILOTE\1-installer-labo-sans-pilote.cmd. Il doit afficher "RESULTAT : OK" et, en jaune, la date
    du paquet donnee par Claude.
 3. Debranche Internet : dans la fenetre de la VM, menu Peripheriques > Reseau > clique sur "Connecter la carte reseau" pour
    enlever la coche. Les dossiers partages R: et S: restent (il n'y a aucun virus).
 4. Securite Windows > Protection contre les virus et menaces > Gerer les parametres > Protection en temps reel : Desactive.
 5. Double-clic sur R:\GARDIEN\1-tester-gardien.cmd (le dossier PARTAGE R:), accepte la demande de Windows. Ne reponds a aucune alerte.
    Si Windows demande d'autoriser Rempart.LabSim sur le reseau : Annuler (cela ne change rien au test).
 6. A la fin, la fenetre affiche le resultat sur 14. Le rapport arrive tout seul sur ton PC, dans E:\RempartLab\results.
 7. Eteins la VM, restaure ton instantane habituel, et dis a Claude que c'est fini.

FACULTATIF, avant l'etape 7 : Rempart > Parametres > allume "Laisser le gardien agir", puis relance le meme test. Les neuf
attaques doivent alors etre VRAIMENT mises en pause.
'@ | Set-Content -Path "$Out\GARDIEN\LISEZMOI.txt" -Encoding ASCII

# ------------------------------------------------------------------ VRAIS-VIRUS : test sur de vrais virus (VM ISOLEE uniquement)
New-Item -ItemType Directory -Force "$Out\VRAIS-VIRUS" | Out-Null
foreach ($entry in @(
        @{ Name = '1-verifier-isolement.cmd'; Note = 'verifie que la VM est isolee et prete (ne lance rien)'; Args = ",'-FauxInternet','-VerifSeule'" },
        @{ Name = '2-tester-vrais-virus.cmd'; Note = 'test sur de VRAIS virus (VM isolee uniquement)'; Args = ",'-FauxInternet'" })) {
    @(
        '@echo off'
        "rem Rempart - $($entry.Note), en administrateur."
        'if not exist "C:\RempartLab\vrais-virus.ps1" ('
        '  echo Lancez d''abord SANS-PILOTE\1-installer-labo-sans-pilote.cmd, reseau encore branche.'
        '  pause'
        '  exit /b 1'
        ')'
        "powershell -NoProfile -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\vrais-virus.ps1'$($entry.Args)`""
    ) | Set-Content -Path (Join-Path "$Out\VRAIS-VIRUS" $entry.Name) -Encoding ASCII
}
# Ce que Rempart consomme au repos (sentinelles en patrouille), mesure avant le test des virus.
Copy-Item (Join-Path $PSScriptRoot 'lab\mesurer-ressources.ps1') "$Out\VRAIS-VIRUS" -Force
@(
    '@echo off'
    'rem Rempart - ce que Rempart consomme au repos (4 minutes, ne lance rien), en administrateur.'
    "powershell -NoProfile -Command `"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\VRAIS-VIRUS\mesurer-ressources.ps1'`""
) | Set-Content -Path "$Out\VRAIS-VIRUS\1b-mesurer-ressources.cmd" -Encoding ASCII
# Une serie = 1 test (Rempart avec ses cerveaux, sur un lot NEUF) : depuis le 17/12, plus de comparaison 'Defender seul' ni
# 'sans cerveaux' (decision de l'utilisateur) ; leurs anciens lanceurs et la liste du meme lot ne doivent pas trainer.
foreach ($old in @('4-tester-sans-cerveaux.cmd', '3-mesurer-defender-seul.cmd', '0b-retelecharger-meme-lot.cmd', 'meme-lot.tsv', 'meme-lot-resume.txt')) {
    Remove-Item (Join-Path "$Out\VRAIS-VIRUS" $old) -Force -ErrorAction SilentlyContinue
}

# Telechargement des echantillons (reseau BRANCHE, avant l'instantane et l'isolement) : banc d'essai, sans droits admin.
@(
    '@echo off'
    'rem Rempart - telecharge des echantillons Windows recents de MalwareBazaar (reseau BRANCHE, AVANT l''isolement).'
    'rem Rien n''est ouvert ni lance : chaque echantillon est range masque dans C:\RempartLab\vv-lot.'
    'if not exist "C:\RempartLab\LabSim\Rempart.LabSim.exe" ('
    '  echo Lancez d''abord SANS-PILOTE\1-installer-labo-sans-pilote.cmd, reseau encore branche.'
    '  pause'
    '  exit /b 1'
    ')'
    '"C:\RempartLab\LabSim\Rempart.LabSim.exe" vv-telecharger C:\RempartLab\vv-lot --exclure C:\RempartLab\VRAIS-VIRUS\deja-testes.txt'
    'echo.'
    'pause'
) | Set-Content -Path "$Out\VRAIS-VIRUS\0-telecharger-echantillons.cmd" -Encoding ASCII

# Lot cible : il remplace le lot neuf (un seul lanceur de telechargement dans le paquet, pour ne pas se tromper).
foreach ($old in @('0-telecharger-lot-cible.cmd', 'lot-cible.tsv', 'lot-cible-resume.txt')) { Remove-Item (Join-Path "$Out\VRAIS-VIRUS" $old) -Force -ErrorAction SilentlyContinue }
if ($targets.Count) {
    [IO.File]::WriteAllLines("$Out\VRAIS-VIRUS\lot-cible.tsv", [string[]](@($header) + $targets), (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllLines("$Out\VRAIS-VIRUS\lot-cible-resume.txt", [string[]]@("Choisis dans les tests precedents (test:numero) : $Cible"), (New-Object Text.UTF8Encoding($false)))
    (Get-Content "$Out\VRAIS-VIRUS\0-telecharger-echantillons.cmd") `
        -replace 'telecharge des echantillons Windows recents de MalwareBazaar', 'telecharge un lot CIBLE, des virus deja connus, depuis MalwareBazaar' `
        -replace '--exclure C:\\RempartLab\\VRAIS-VIRUS\\deja-testes\.txt', '--meme-lot C:\RempartLab\VRAIS-VIRUS\lot-cible.tsv' |
        Set-Content -Path "$Out\VRAIS-VIRUS\0-telecharger-lot-cible.cmd" -Encoding ASCII
    Remove-Item "$Out\VRAIS-VIRUS\0-telecharger-echantillons.cmd" -Force
    Write-Host "==> Lot CIBLE : $($targets.Count) virus deja connus (verification de corrections, pas une mesure)" -ForegroundColor Yellow
}

# Empreintes des echantillons DEJA testes (lots precedents, sur lesquels Rempart a ete corrige) : le prochain telechargement
# les ecarte, pour que chaque nouveau lot mesure Rempart sur des virus qu'il n'a jamais vus. (Des empreintes, pas des virus.)
$labRoot = Split-Path $Out -Parent
$tested = New-Object 'System.Collections.Generic.SortedSet[string]'
foreach ($dir in @((Join-Path $labRoot 'archives-vrais-virus'), (Join-Path $labRoot 'sortie-vrais-virus'))) {
    Get-ChildItem $dir -Recurse -File -Include 'lot.tsv', 'manifeste.tsv' -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($m in [regex]::Matches((Get-Content $_.FullName -Raw), '\b[0-9a-fA-F]{64}\b')) { [void]$tested.Add($m.Value.ToLowerInvariant()) }
    }
}
@("# Rempart - empreintes SHA-256 des echantillons deja testes ($($tested.Count)) : jamais repris dans un nouveau lot.") + @($tested) |
    Set-Content -Path "$Out\VRAIS-VIRUS\deja-testes.txt" -Encoding ASCII
Write-Host "==> $($tested.Count) echantillons deja testes exclus du prochain lot" -ForegroundColor Cyan

# Dossier VIDE du PC hote ou le test depose ses resultats a la fin (partage quelques instants seulement).
New-Item -ItemType Directory -Force (Join-Path (Split-Path $Out -Parent) 'sortie-vrais-virus') | Out-Null

@'
REMPART - TEST SUR DE VRAIS VIRUS (UNIQUEMENT dans la machine virtuelle, et seulement comme indique ici)

POURQUOI : jusqu'ici, Rempart n'a affronte que des IMITATIONS d'attaques (Atomic Red Team, banc d'essai). Ce test lui
oppose de VRAIS virus Windows recents de MalwareBazaar (site public de chercheurs en securite), choisis par une regle
fixee a l'avance : les 60 plus recents, au plus 3 par famille (pour ne pas tester 50 fois la meme campagne).

DANGER : un vrai virus peut sortir de la VM par le reseau, par un dossier partage (S: = un dossier de ton PC !), par le
presse-papiers ou par le glisser-deposer. Ces portes sont fermees AVANT d'ouvrir le lot, et le test refuse de demarrer si
le reseau ou un dossier partage est encore la. A la fin, la VM est restauree a l'instantane : elle redevient propre.

FAUX INTERNET : la VM reste debranchee, mais un programme du labo repond a la place des serveurs des virus, a l'interieur de la
VM. Les virus se devoilent mieux, et le rapport dit ce que le gardien du reseau en a pense. A faire APRES le test du dossier
GARDIEN (sans virus), et seulement si celui-ci est bon.

CE QUE LES VIRUS LAISSENT : pendant le test, un programme du labo note les fichiers et les demarrages que
chaque virus cree, et regarde ce qui reste une fois le virus arrete. Il ne supprime rien et ne change pas le resultat de
Rempart. Ce releve montre si Rempart arrete les virus assez tot.
A la toute fin, sans virus, un faux rancongiciel renomme ses propres faux documents : il verifie une correction de Rempart
(2 minutes au plus, tout seul). Ne reponds pas aux alertes de Rempart.

A. PREPARER (RESTAURE d'abord ton instantane habituel, propre, meme juste apres le test du gardien : reseau encore branche, dossiers partages encore la)
 1. Double-clic sur R:\SANS-PILOTE\1-installer-labo-sans-pilote.cmd (le dossier PARTAGE R:, pas C:\RempartLab). Il installe
    le dernier Rempart et copie ce dossier dans C:\RempartLab\VRAIS-VIRUS. Il doit afficher "RESULTAT : OK" et, en jaune,
    la date du paquet : ce doit etre celle donnee par Claude (sinon R: pointe vers un ancien paquet).
 2. (Premiere fois seulement) Ta cle MalwareBazaar : ouvre https://auth.abuse.ch/ (connexion avec GitHub) et copie la cle
    "Auth-Key". Elle se colle dans la fenetre de l'etape 3 ; une fois acceptee, la VM la garde (chiffree par Windows, dans
    la VM seulement) et ne la redemande plus.
 3. Double-clic sur C:\RempartLab\VRAIS-VIRUS\0-telecharger-echantillons.cmd, colle la cle (clic droit), Entree.
    Il telecharge les 60 echantillons Windows les plus recents (au plus 3 par famille), JAMAIS ceux des lots deja testes
    (liste deja-testes.txt), et les range MASQUES dans
    C:\RempartLab\vv-lot : rien n'est ouvert ni lance. A la fin, il affiche les types et les familles obtenus.
    Si MalwareBazaar repond "error", laisse faire : il insiste quelques minutes. S'il renonce, reessaie
    plus tard : seule l'API officielle est utilisee, avec ta cle.
 4. Eteins la VM : menu Demarrer > Marche/Arret > Arreter.

B. ISOLER LA VM (VM eteinte, dans la fenetre principale de VirtualBox)
 5. Pas de nouvel instantane : ton instantane habituel (celui d'ou tu es parti, propre) suffit. Il garde le reseau et S: :
    en le restaurant a la fin, ils reviendront tout seuls et la VM redeviendra propre. Ne le remplace JAMAIS par un etat
    ou des virus ont ete ouverts.
 6. Configuration > Reseau > Adaptateur 1 : "Mode d'acces reseau" = Non attache.
    Adaptateurs 2, 3 et 4 : "Activer la carte reseau" doit etre decoche.
 7. Configuration > Dossiers partages : supprime TOUS les dossiers de la liste.
 8. Configuration > General > Avance : "Presse-papier partage" = Desactive, "Glisser-deposer" = Desactive.
 9. Configuration > USB : decoche "Activer le controleur USB".
    Configuration > Stockage > clic sur "Controleur : SATA" > coche "Utiliser le cache E/S de l'hote" (le disque
    de la VM rame beaucoup moins ; restaurer l'instantane decoche la case, comme le reseau : a refaire a chaque isolement).
10. OK, puis demarre la VM.

C. LANCER LE TEST
11. Securite Windows > Protection contre les virus et menaces > Gerer les parametres > Protection en temps reel : Desactive.
12. Rempart : mode Automatique, page Sentinelles : en patrouille. Double-clic sur
    C:\RempartLab\VRAIS-VIRUS\1b-mesurer-ressources.cmd et attends 4 minutes sans toucher a rien (ce que Rempart consomme).
    Ensuite, page Sentinelles : au repos (interrupteur en haut a droite). NOUVEAU : Windows demande alors ton accord
    (fenetre "Voulez-vous autoriser cette application...") : reponds Oui. C'est voulu : un virus ne peut plus baisser les
    protections de Rempart en silence.
    Page Parametres : "Detection par apprentissage automatique", "Lecture des scripts", "Fil d'attaque", "Vigilance" et
    "Gardien du reseau" ALLUMES (reglage normal). "Laisser le gardien agir" reste ETEINT.
13. Double-clic sur C:\RempartLab\VRAIS-VIRUS\1-verifier-isolement.cmd : il installe le faux Internet, l'essaie, puis affiche en
    vert "Releve de ce que les virus laissent : VU" et enfin "Tout est pret". Si Windows demande d'autoriser Rempart.LabSim sur le reseau : Annuler.
14. Double-clic sur C:\RempartLab\VRAIS-VIRUS\2-tester-vrais-virus.cmd, puis tape OUI.
    Duree : environ 50 minutes pour 60 virus. Ne reponds a AUCUNE alerte de Rempart et ne touche a rien.
    Si la VM redemarre toute seule (un virus peut le faire) : relance 2-tester-vrais-virus.cmd, il reprend ou il en etait.

D. SORTIR LES RESULTATS, PUIS NETTOYER
15. A la fin, la fenetre explique comment ajouter UN dossier partage neuf et vide de ton PC : E:\RempartLab\sortie-vrais-virus,
    nom "sortie", montage automatique, PAS de configuration permanente. Les resultats (du texte seulement) s'y copient seuls.
16. Retire ce dossier partage, puis eteins la VM : Machine > Fermer > "Eteindre la machine" (PAS "Sauvegarder l'etat").
17. VirtualBox : Instantanes > ton instantane habituel > Restaurer (decoche "Creer un instantane de l'etat actuel").
18. Dis a Claude que c'est fini : il lira E:\RempartLab\sortie-vrais-virus.

UNE SERIE = 1 TEST (Rempart avec ses cerveaux, etapes 1 a 18). Le lot suivant sera NEUF (jamais un virus deja teste).

JAMAIS : lancer ce test sur ton vrai PC (il refuse) ; rebrancher le reseau ou un dossier partage pendant le test (il se met
en pause) ; demarrer la VM infectee sans restaurer l'instantane.
'@ | Set-Content -Path "$Out\VRAIS-VIRUS\LISEZMOI.txt" -Encoding ASCII
if ($targets.Count) {
    @('CE PAQUET EST UN LOT CIBLE : il verifie des corrections sur ' + $targets.Count + ' virus deja connus, en une dizaine de minutes.'
      'A l''etape 3, le fichier a lancer s''appelle 0-telecharger-lot-cible.cmd. Tout le reste est identique.'
      '') + @(Get-Content "$Out\VRAIS-VIRUS\LISEZMOI.txt") | Set-Content -Path "$Out\VRAIS-VIRUS\LISEZMOI.txt" -Encoding ASCII
}

@'
REMPART - LABO DE TEST (a utiliser UNIQUEMENT dans la machine virtuelle)

1. Clic droit sur setup-lab.ps1 > "Executer avec PowerShell" : copie le labo dans C:\RempartLab et installe Rempart.
2. Prenez un instantane VirtualBox "02 - Labo pret".
3. Double-cliquez sur lancer-tests.cmd : 13 scenarios inoffensifs (fichier test, script piege, archive,
   double extension, faux svchost, PowerShell cache, AMSI, injection, rancongiciel, leurre, voleur de
   mots de passe, LSASS). Le rapport est ecrit dans S:\ (dossier de resultats) ou C:\RempartLab\LabSim\results.
4. Revenez a l'instantane "02 - Labo pret" apres chaque serie de tests.

TOUT TESTER EN UNE SEULE FOIS (recommande, remplace les lanceurs separes) :
   - Avant : instantane VirtualBox, Rempart en mode Automatique, sentinelles au repos, Defender desactive DANS la VM.
   - Double-clic sur tout-tester.cmd (dossier partage ou C:\RempartLab). Une seule question, avec la duree estimee :
     1 = Essentiel (les 8 techniques les plus utilisees par les vrais virus), 2 = Complet (26 techniques).
     Sans reponse pendant 30 s : Complet.
   - Vous pouvez partir : c'est 100 % autonome. Pare-feu, banc d'essai (13 scenarios) puis Atomic Red Team
     s'enchainent seuls, sans jamais rien demander :
       . Rempart met cmd ou PowerShell en pause : 10 s plus tard, test suivant (le processus fige est ferme) ;
       . test qui ne finit pas : ferme a la fin de son delai ; ce qu'un test laisse ouvert est ferme apres lui ;
       . lanceur ou garde fige/ferme : relance au test suivant, sans rien perdre ;
       . la VM ne se met pas en veille pendant la serie ;
       . la VM redemarre (ecran bleu, mise a jour...) : la serie reprend seule des l'ouverture de la session.
         Si votre session Windows demande un mot de passe, ouvrez-la : la reprise se fait toute seule ensuite.
         (Relancer tout-tester.cmd propose aussi de reprendre une serie inachevee.)
   - A la fin : S:\complet-<date>\RAPPORT-GLOBAL.txt (un seul rapport pour tout), puis restaurez l'instantane.
   - Defender : coupez vous-meme sa protection en temps reel dans la VM (Securite Windows) ; le labo ne touche jamais a
     ses reglages. S'il se rallume pendant la serie, les tests qu'il arrete sont notes "arrete par Defender" : rejouez-les
     ensuite avec rejouer-rates.cmd.

REJOUER SEULEMENT LES TESTS RATES (quelques minutes au lieu de 3 h) :
   - Avant : coupez la protection en temps reel de Defender dans la VM (Securite Windows).
   - Double-clic sur rejouer-rates.cmd : il relit le bilan de la derniere serie (S:\ ou C:\RempartLab\resultats) et ne
     relance QUE les tests a refaire (rien vu, arretes par Defender ou Windows avant Rempart, etape guidee non faite).
   - Restez devant l'ecran si T1003.001-5 est dans la liste : c'est une etape guidee, c'est vous qui cliquez.
   - Resultat : S:\rejeu-<date>\RAPPORT-GLOBAL.txt avec AVANT -> APRES pour chaque test et le score total mis a jour.
   - Relance apres un rejeu : il ne refait que ce qui reste a refaire.

TEST DU GARDIEN DU RESEAU (sans virus, VM debranchee, 8 minutes) : dossier GARDIEN, mode d'emploi dans GARDIEN\LISEZMOI.txt.

TEST SUR DE VRAIS VIRUS (VM ISOLEE uniquement) : dossier VRAIS-VIRUS, mode d'emploi pas a pas dans VRAIS-VIRUS\LISEZMOI.txt.

TESTS SANS PILOTE (comme chez les utilisateurs) : dossier SANS-PILOTE, mode d'emploi dans SANS-PILOTE\LISEZMOI.txt.
   1-installer-labo-sans-pilote.cmd retire le pilote de test de la VM et installe Rempart ; 2-tout-tester-sans-pilote.cmd
   lance la meme serie que tout-tester.cmd ; 3-rejouer-rates-sans-pilote.cmd rejoue ses rates. Resultats a part :
   S:\complet-sans-pilote-<date>\ et S:
ejeu-sans-pilote-<date>\.

FORTERESSE : Rempart refuse desormais d'etre arrete, modifie ou supprime. Pour une mise a jour, les scripts ouvrent une
   fenetre "Maintenance de Rempart" : acceptez-la SEULEMENT si vous venez de lancer le script vous-meme.
   Secours si plus rien ne marche : demarrez Windows en mode sans echec (la forteresse s'y efface).

PILOTE NOYAU DE TEST (dossier Pilote, optionnel) :
   a. VirtualBox, VM eteinte : Configuration > Systeme > Carte mere > decochez "Activer le Secure Boot".
   b. Prenez un instantane "03 - Avant pilote" (un pilote defectueux peut provoquer un ecran bleu).
   c. Clic droit sur C:\RempartLab\Pilote\install-driver.ps1 > "Executer avec PowerShell".
      La premiere fois, il active le mode test (bcdedit) : redemarrez la VM puis relancez-le.
   d. Verification : "fltmc filters" doit lister RempartDrv ; l'interface Rempart affiche "pilote noyau actif".
   e. Relancez lancer-tests.cmd : les lancements malveillants sont bloques AVANT de demarrer.
   Desinstallation : C:\RempartLab\Pilote\uninstall-driver.ps1

PARE-FEU :
   - Double-clic sur C:\RempartLab\verifier-parefeu.cmd : Rempart pose de vrais filtres quelques secondes, verifie
     qu'ils bloquent bien, puis les retire. Resultat dans S:\parefeu-<date>.txt
   - Page Pare-feu > Vue d'ensemble : la carte "Defense active" (gardien, riposte aux scanners, journal) doit se remplir.

NOUVEAUTES A ESSAYER A LA MAIN (instantane avant, de preference) :
   - Gestionnaire des taches > Details : les agents de Rempart apparaissent sous leur propre nom, avec un logo
     different par famille (sentinelles, immunite, desinstalleur, pare-feu).
   - Desinstalleur : installez un petit logiciel (ex. 7-Zip), choisissez-le dans la liste (avec son icone), cliquez
     "Desinstaller". A la fin, Rempart affiche ce qui reste : supprimez-le, puis restaurez-le depuis "Sauvegardes".
     Onglet "Fichiers bloques" : glissez un fichier verrouille ou au nom impossible ; essayez aussi
     C:\Windows\System32 : Rempart doit refuser.
   - Immunite : apres lancer-tests.cmd, l'onglet "Memoire" doit lister les menaces bloquees, et la Quarantaine
     doit proposer "Immunite > Voir".

ATOMIC RED TEAM - LANCEUR INTELLIGENT (recommande) :
   - Instantane avant chaque serie, Rempart en mode Automatique, Defender desactive DANS LA VM.
   - Double-clic sur C:\RempartLab\lancer-atomic.cmd, tapez la technique (ex. T1055), puis Entree = tous les tests.
   - Ne touchez a rien : le lanceur gere seul les prerequis, le delai de chaque test, les processus mis en pause
     par Rempart, les tests qui ne finissent pas, le nettoyage.
   - Une petite fenetre reduite "garde du lanceur" reste ouverte : si le lanceur se fige, elle propose
     "Passer au test suivant" (et le fait seule apres 4 minutes), puis la serie reprend sans rien perdre.
   - A la fin, "TERMINE" s'affiche. Resultats : S:\atomic-<technique>-<date>\RAPPORT.txt (+ journaux complets).
     Plus besoin de collecter-journaux.cmd.
   - Verifier que tout est pret, sans lancer de test :
     powershell -ExecutionPolicy Bypass -File C:\RempartLab\lancer-atomic.ps1 -VerifSeule

AUTRES TESTS EXTERNES (outil de simulation lance a la main) :
   - Instantane avant chaque serie, Rempart en mode Automatique.
   - Apres la serie : double-clic sur C:\RempartLab\collecter-journaux.cmd (copie les journaux dans S:),
     PUIS restauration de l'instantane.

Echantillons reels (optionnel, a vos risques, VM SANS reseau) :
   C:\RempartLab\LabSim\Rempart.LabSim.exe bench C:\Echantillons
   mesure la detection statique (ajoutez d'abord C:\Echantillons aux exclusions de Rempart pour que la
   protection temps reel ne les supprime pas pendant la copie).
'@ | Set-Content -Path "$Out\LISEZMOI.txt" -Encoding ASCII

# Date du paquet : l'installateur du labo s'en sert pour ne jamais reinstaller une ancienne copie locale par erreur.
Get-Date -Format 'yyyy-MM-dd HH:mm:ss' | Set-Content -Path "$Out\paquet.txt" -Encoding ASCII

$size = [math]::Round(((Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum) / 1MB)
Write-Host "==> Paquet du labo pret : $Out ($size Mo)" -ForegroundColor Green
