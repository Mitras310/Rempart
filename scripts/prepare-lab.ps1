<#
  Rempart - preparation du paquet pour la VM de test.

  Produit dans $Out (par defaut D:\RempartLab\to-vm) :
    Rempart\         Rempart autonome (.NET embarque : rien a installer dans la VM) + install.ps1
    LabSim\          banc d'essai inoffensif Rempart.LabSim.exe (fichier unique)
    setup-lab.ps1    a lancer dans la VM : copie locale + installation de Rempart
    lancer-tests.cmd a lancer dans la VM : execute tous les scenarios (en administrateur)
    LISEZMOI.txt

  Usage (sur le PC hote) :
    powershell -ExecutionPolicy Bypass -File scripts\prepare-lab.ps1
#>
param([string]$Out = 'D:\RempartLab\to-vm')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$mirror = Join-Path $env:LOCALAPPDATA 'Rempart\build-src'

Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources" }

# Le dossier peut etre partage avec la VM (lecteur R:) : on vide son contenu sans supprimer le dossier lui-meme.
New-Item -ItemType Directory -Force $Out | Out-Null
Get-ChildItem $Out -Force | Remove-Item -Recurse -Force
New-Item -ItemType Directory -Force "$Out\Rempart", "$Out\LabSim" | Out-Null

Push-Location $mirror
try {
    Write-Host "==> Publication autonome de Rempart" -ForegroundColor Cyan
    foreach ($proj in 'src\Rempart.Service\Rempart.Service.csproj', 'src\Rempart.UI\Rempart.UI.csproj') {
        dotnet publish $proj -c Release -r win-x64 --self-contained true -o "$Out\Rempart" -nologo -v minimal
        if ($LASTEXITCODE -ne 0) { throw "Echec de publication : $proj" }
    }

    Write-Host "==> Publication du banc d'essai" -ForegroundColor Cyan
    dotnet publish 'tools\Rempart.LabSim\Rempart.LabSim.csproj' -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "$Out\LabSim" -nologo -v minimal
    if ($LASTEXITCODE -ne 0) { throw "Echec de publication du banc d'essai" }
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
robocopy $PSScriptRoot $dst /MIR /XD resultats /NFL /NDL /NJH /NJS /NP | Out-Null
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
@($lines) + "" + "Code de sortie : $code" + "" + "===== Gestionnaire des taches =====" | Set-Content $out -Encoding UTF8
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
foreach ($name in 'lancer-atomic.ps1', 'atomic-etape.ps1', 'garde-atomic.ps1', 'tout-tester.ps1') {
    $text = [IO.File]::ReadAllText((Join-Path $root "scripts\lab\$name"), [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $Out $name), $text, $bom)
}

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
  copy /y "%~dp0garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1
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
  copy /y "%~dp0garde-atomic.ps1" "C:\RempartLab\" >nul 2>&1
  copy /y "%~dp0LabSim\Rempart.LabSim.exe" "C:\RempartLab\LabSim\" >nul 2>&1
)
if "%~1"=="" (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1'"
) else (
  powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\RempartLab\tout-tester.ps1','-Profil','%~1'"
)
'@ | Set-Content -Path "$Out\tout-tester.cmd" -Encoding ASCII

@'
REMPART - LABO DE TEST (a utiliser UNIQUEMENT dans la machine virtuelle)

1. Clic droit sur setup-lab.ps1 > "Executer avec PowerShell" : copie le labo dans C:\RempartLab et installe Rempart.
2. Prenez un instantane VirtualBox "02 - Labo pret".
3. Double-cliquez sur lancer-tests.cmd : 12 scenarios inoffensifs (fichier test, script piege, archive,
   double extension, faux svchost, PowerShell cache, AMSI, injection, rancongiciel, leurre, voleur de
   mots de passe, LSASS). Le rapport est ecrit dans S:\ (dossier de resultats) ou C:\RempartLab\LabSim\results.
4. Revenez a l'instantane "02 - Labo pret" apres chaque serie de tests.

TOUT TESTER EN UNE SEULE FOIS (recommande, remplace les lanceurs separes) :
   - Avant : instantane VirtualBox, Rempart en mode Automatique, sentinelles au repos, Defender desactive DANS la VM.
   - Double-clic sur tout-tester.cmd (dossier partage ou C:\RempartLab). Une seule question, avec la duree estimee :
     1 = Essentiel (les 8 techniques les plus utilisees par les vrais virus), 2 = Complet (26 techniques).
     Sans reponse pendant 30 s : Complet.
   - Vous pouvez partir : c'est 100 % autonome. Pare-feu, banc d'essai (12 scenarios) puis Atomic Red Team
     s'enchainent seuls, sans jamais rien demander :
       . Rempart met cmd ou PowerShell en pause : 10 s plus tard, test suivant (le processus fige est ferme) ;
       . test qui ne finit pas : ferme a la fin de son delai ; ce qu'un test laisse ouvert est ferme apres lui ;
       . lanceur ou garde fige/ferme : relance au test suivant, sans rien perdre ;
       . la VM ne se met pas en veille pendant la serie ;
       . la VM redemarre (ecran bleu, mise a jour...) : la serie reprend seule des l'ouverture de la session.
         Si votre session Windows demande un mot de passe, ouvrez-la : la reprise se fait toute seule ensuite.
         (Relancer tout-tester.cmd propose aussi de reprendre une serie inachevee.)
   - A la fin : S:\complet-<date>\RAPPORT-GLOBAL.txt (un seul rapport pour tout), puis restaurez l'instantane.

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

$size = [math]::Round(((Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum) / 1MB)
Write-Host "==> Paquet du labo pret : $Out ($size Mo)" -ForegroundColor Green
