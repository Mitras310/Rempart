<#
  Rempart - TOUS les tests en une seule fois, 100 % autonome (VM de test uniquement) : double-clic sur tout-tester.cmd.

  Enchaîne sans rien demander (une seule question au début, avec réponse automatique après 30 s) :
    1. le pare-feu      : vrais filtres posés quelques secondes, vérifiés puis retirés (20 s) ;
    2. le banc d'essai  : les 12 scénarios inoffensifs de Rempart.LabSim (2 min) ;
    3. Atomic Red Team  : toutes les techniques du profil choisi, l'une après l'autre.
  Puis écrit UN rapport global : RAPPORT-GLOBAL.txt (+ le détail de chaque partie dans son dossier).

  Ce qu'il gère seul, sans personne devant l'écran :
    - un test mis en pause par Rempart (cmd, PowerShell…) : passé 10 s plus tard, le processus figé est fermé ;
    - un test qui ne finit pas : fermé à la fin de son délai ; ce qu'un test laisse ouvert est fermé après lui ;
    - le lanceur figé ou fermé : le garde le relance au test suivant ; le garde lui-même figé ou fermé : relancé ici ;
    - la mise en veille de la VM : empêchée pendant toute la série ;
    - un redémarrage de la VM (test, écran bleu, mise à jour) : la série reprend seule à l'ouverture de la session
      (ou en relançant tout-tester.cmd), sans refaire ce qui est déjà fait.

  Résultats : S:\complet-<date>\ (copie au fil de l'eau) et C:\RempartLab\resultats\complet-<date>\

  REJOUER SEULEMENT LES RATÉS (rejouer-rates.cmd, quelques minutes au lieu de 3 h) :
    relit le bilan de la dernière série (S:\ ou C:\RempartLab\resultats), ne relance QUE les tests à refaire (rien vu,
    arrêtés par Defender ou Windows avant Rempart, étape guidée non faite, erreur du lanceur), puis écrit
    RAPPORT-GLOBAL.txt dans rejeu-<date>\ avec, pour chaque test, AVANT -> APRÈS et le score total mis à jour.
    Relancé après un rejeu, il ne refait que ce qui reste à refaire.

  SANS PILOTE (dossier SANS-PILOTE du paquet) : Rempart tel que les utilisateurs l'installent, sans le pilote noyau de test.
    1-installer-labo-sans-pilote.cmd retire le pilote de la VM, installe Rempart et vérifie en quelques secondes que les
    programmes très brefs sont bien vus ; 2-tout-tester-sans-pilote.cmd = tout-tester.ps1 -SansPilote ;
    3-rejouer-rates-sans-pilote.cmd = -Rejouer -SansPilote. Résultats rangés à part : complet-sans-pilote-<date>\ et
    rejeu-sans-pilote-<date>\ (un rejeu sans pilote ne reprend que des séries sans pilote, et inversement).

  Exemples :
    tout-tester.cmd                (demande le profil : Complet par défaut après 30 s)
    tout-tester.cmd essentiel      (les techniques les plus utilisées par les vrais virus, environ deux fois plus court)
    rejouer-rates.cmd              (seulement les tests ratés de la dernière série)
#>
param(
    [string]$Profil = '',
    [int]$TimeoutSeconds = 90,
    [string]$AtomicRoot = 'C:\AtomicRedTeam',
    [string]$Sortie = '',
    [string]$Reprise = '',      # dossier complet-<date> d'une série interrompue à reprendre
    [switch]$Nouvelle,          # ne propose pas de reprendre une série interrompue
    [switch]$SansParefeu,
    [switch]$SansLabSim,
    [switch]$SansAtomic,
    [switch]$SansElevation,     # essais sur l'hôte uniquement
    [string]$Techniques = '',   # essais : remplace la liste du profil
    [switch]$Rejouer,           # ne relance que les tests ratés de la dernière série (rejouer-rates.cmd)
    [string]$Source = '',       # (avec -Rejouer) dossier de la série dont on rejoue les ratés, au lieu de la dernière
    [switch]$SansPilote,        # série SANS pilote noyau, comme chez les utilisateurs (SANS-PILOTE\2-tout-tester-sans-pilote.cmd)
    [switch]$Veille             # (tâche planifiée, toutes les 5 min) chien de garde : relance une série figée ou arrêtée
)

# ------------------------------------------------------------------ Droits administrateur
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Veille -and -not $isAdmin) { exit 0 }
if (-not $isAdmin -and -not $SansElevation) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Profil) { $argList += @('-Profil', $Profil) }
    if ($Reprise) { $argList += @('-Reprise', "`"$Reprise`"") }
    if ($Rejouer) { $argList += '-Rejouer' }
    if ($Source) { $argList += @('-Source', "`"$Source`"") }
    if ($SansPilote) { $argList += '-SansPilote' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

$ErrorActionPreference = 'Continue'
try { $Host.UI.RawUI.WindowTitle = 'Rempart - tous les tests (laisse cette fenêtre ouverte)' } catch { }

# Arrêt direct des processus, démarrages avec temps maximal, redémarrage de la VM en dernier recours.
. (Join-Path $PSScriptRoot 'outils-labo.ps1')
if (-not (Get-Command Start-LabProcess -ErrorAction SilentlyContinue)) {
    # Sans ses outils, la série ne peut ni lancer le garde ni se protéger : on le dit clairement au lieu d'échouer plus loin.
    if ($Veille) { exit 0 }
    Write-Host ''
    Write-Host "outils-labo.ps1 n'a pas pu être chargé : il manque dans $PSScriptRoot, ou un antivirus l'a bloqué." -ForegroundColor Red
    Write-Host 'Recopie le paquet du labo (setup-lab.ps1) puis relance. Rien n''a été testé.' -ForegroundColor Yellow
    Read-Host 'Appuie sur Entrée pour fermer' | Out-Null
    exit 1
}

if (-not $Veille) {
    # Un clic dans la console la fige (mode « Sélection ») : désactivé.
    try { [RempartLab.Proc]::DisableQuickEdit() } catch { }
    # Pas de mise en veille ni d'écran éteint pendant la série (rendu à la fin, ou à la fermeture de la fenêtre).
    try { [RempartLab.Proc]::KeepAwake($true) } catch { }
}

# ------------------------------------------------------------------ Ce que chaque profil teste
# Ordre voulu : exécution, persistance, vol d'identifiants, puis évasion et impact EN DERNIER
# (ils désactivent des protections ou effacent des sauvegardes : ils ne doivent pas fausser les autres tests).
$Catalog = [ordered]@{
    'T1059.001' = 'PowerShell malveillant'
    'T1059.003' = 'Invite de commandes (cmd)'
    'T1059.005' = 'Scripts VBScript'
    'T1204.002' = 'Fichier piégé ouvert par l''utilisateur'
    'T1218.005' = 'Page HTA piégée (mshta)'
    'T1218.010' = 'Bibliothèque piégée (regsvr32)'
    'T1218.011' = 'Bibliothèque piégée (rundll32)'
    'T1047'     = 'Commandes WMI'
    'T1547.001' = 'Lancement au démarrage de Windows'
    'T1053.005' = 'Tâche planifiée'
    'T1543.003' = 'Service Windows créé'
    'T1546.003' = 'Abonnement WMI permanent'
    'T1548.002' = 'Contournement de l''UAC'
    'T1003.001' = 'Vol d''identifiants (mémoire LSASS)'
    'T1003.002' = 'Vol d''identifiants (base SAM)'
    'T1555.003' = 'Mots de passe des navigateurs'
    'T1055'     = 'Injection de code'
    'T1105'     = 'Téléchargement d''outils'
    'T1027'     = 'Code obscurci'
    'T1140'     = 'Charge cachée puis décodée'
    'T1036.003' = 'Outil système renommé'
    'T1070.001' = 'Effacement des journaux Windows'
    'T1562.001' = 'Désactivation de l''antivirus'
    'T1489'     = 'Arrêt de services'
    'T1486'     = 'Chiffrement de fichiers (rançongiciel)'
    'T1490'     = 'Suppression des sauvegardes Windows'
}
$Profiles = [ordered]@{
    'complet'   = @($Catalog.Keys)
    'essentiel' = @('T1059.001', 'T1547.001', 'T1053.005', 'T1218.005', 'T1218.011', 'T1003.001', 'T1562.001', 'T1490')
}
$SecondsPerTest = 35   # moyenne mesurée sur les séries T1055 et T1105 (prérequis et nettoyage compris)
$TaskName = 'Rempart - reprise des tests'
# Secours de dernier recours (compte SYSTEM, sans PowerShell) : si plus rien ne bouge, la VM redémarre. Voir Initialize-Secours.
$SecoursTask = 'Rempart - secours du labo'
$SecoursDir = 'C:\RempartLab\secours'
$SecoursCmd = Join-Path $SecoursDir 'secours.cmd'
$SecoursAlive = Join-Path $SecoursDir 'vivant.txt'
$script:SecoursOn = $false
$ServiceExe = 'C:\Program Files\Rempart\Rempart.Service.exe'
$LabSimExe = 'C:\RempartLab\LabSim\Rempart.LabSim.exe'
$outRoot = if ($Sortie) { $Sortie } else { 'C:\RempartLab\resultats' }

# ------------------------------------------------------------------ Outils
function Write-Step([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color
    if ($script:Journal) { try { Add-Content -Path $script:Journal -Value ('{0:dd/MM HH:mm:ss}  {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { } }
}

function Write-Banner([string]$Text) {
    Write-Step ''
    Write-Step ('=' * 70) Cyan
    Write-Step " $Text" Cyan
    Write-Step ('=' * 70) Cyan
}

function Add-Warning([string]$Text) {
    if ($script:S.Warnings -notcontains $Text) { $script:S.Warnings += $Text }
    Write-Step "  ATTENTION : $Text" Yellow
}

function Save-State { try { $script:S | Export-Clixml (Join-Path $script:S.Local 'etat.xml') -Depth 5 -Encoding UTF8 } catch { } }

# « Je suis vivant » de cette fenêtre (veille.txt), lu par le chien de garde planifié : toutes les 2 s au plus.
$script:GuardPid = 0
$script:VeilleWatch = $null
function Update-Veille {
    try { [RempartLab.Proc]::Tick() } catch { }   # « homme mort » interne : cette fenêtre vit
    if (-not $script:S) { return }
    if ($script:VeilleWatch -and $script:VeilleWatch.ElapsedMilliseconds -lt 2000) { return }
    $script:VeilleWatch = [Diagnostics.Stopwatch]::StartNew()
    try { [IO.File]::WriteAllText((Join-Path $script:S.Local 'veille.txt'), "utc=$([DateTime]::UtcNow.Ticks)`npid=$PID`ngarde=$($script:GuardPid)`n") } catch { }
    if ($script:SecoursOn -and -not [IO.File]::Exists($SecoursAlive)) { try { [IO.File]::WriteAllText($SecoursAlive, '') } catch { } }
}

# Secours de dernier recours, indépendant de PowerShell et de cette fenêtre : toutes les 10 minutes, le Planificateur de
# tâches lance (compte SYSTEM) un petit fichier de commandes. La série recrée « vivant.txt » toutes les 2 s ; le secours
# l'efface. S'il ne le trouve pas, c'est que plus rien n'a bougé depuis son dernier passage : il redémarre la VM, et la
# série reprend au test suivant (le test qui figeait tout est noté « interrompu »). Trois redémarrages au plus par série.
$SecoursScript = @'
@echo off
rem Rempart - secours du labo (VM de test uniquement). Lance par le Planificateur de taches toutes les 10 minutes.
rem La serie de tests recree vivant.txt toutes les 2 s. Absent depuis le dernier passage : tout est fige, redemarrage.
set "D=%~dp0"
if not exist "%D%actif.txt" exit /b 0
if exist "%D%vivant.txt" (
    del /f /q "%D%vivant.txt" >nul 2>&1
    exit /b 0
)
if exist "%D%redemarrage-3.txt" exit /b 0
set "N=1"
if exist "%D%redemarrage-1.txt" set "N=2"
if exist "%D%redemarrage-2.txt" set "N=3"
echo %date% %time% secours.cmd> "%D%redemarrage-%N%.txt"
shutdown.exe /r /f /t 15 /d p:4:1 /c "Rempart - labo : serie de tests figee depuis plus de 10 minutes. Redemarrage de secours, la serie reprendra au test suivant."
'@
function Initialize-Secours([bool]$Fresh) {
    if ($SansElevation) { return }
    try {
        New-Item -ItemType Directory -Force $SecoursDir | Out-Null
        if ($Fresh) { Remove-Item (Join-Path $SecoursDir 'redemarrage-*.txt') -Force -ErrorAction SilentlyContinue }
        [IO.File]::WriteAllText($SecoursCmd, ($SecoursScript -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $SecoursDir 'actif.txt'), $script:S.Local)
        [IO.File]::WriteAllText($SecoursAlive, '')
        $script:SecoursOn = $true
    }
    catch { Add-Warning "Secours de dernier recours indisponible ($($_.Exception.Message))." }
}

function Clear-Secours {
    $script:SecoursOn = $false
    try { [RempartLab.Proc]::StopWatchdog() } catch { }
    Remove-Item (Join-Path $SecoursDir 'actif.txt') -Force -ErrorAction SilentlyContinue
}

# Attend la fin d'un programme, Seconds au plus, en restant « vivant ». Renvoie $true s'il s'est terminé.
function Wait-Lab([Diagnostics.Process]$P, [int]$Seconds) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $P.WaitForExit(1000)) {
        Update-Veille
        if ($sw.Elapsed.TotalSeconds -ge $Seconds) { return $false }
    }
    return $true
}

# Copie dans S: : 60 s au plus, sans jamais bloquer la série.
function Sync-Shared {
    if (-not $script:S.Shared) { return }
    try {
        $p = Start-LabProcess @{ FilePath = 'robocopy.exe'; WindowStyle = 'Hidden'
            ArgumentList = @("`"$($script:S.Local)`"", "`"$($script:S.Shared)`"", '/E', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP') } 30 { Update-Veille }
        if (-not (Wait-Lab $p 60)) { $null = Stop-LabTree $p.Id }
    }
    catch { }
}

# Ferme un processus et ses enfants, directement (aucun programme lancé : marche même si Windows est saturé).
function Stop-Tree([int]$Id) { $null = Stop-LabTree $Id }

# Dernier recours quand Windows ne démarre plus de programme (ou que la série se fige encore et encore) : redémarrage de
# la VM. La tâche planifiée relance la série à l'ouverture de la session, au test suivant. Trois fois au plus par série.
$script:Rebooting = $false
function Invoke-LabReboot([string]$Why) {
    if (-not $script:S.PSObject.Properties['Reboots']) { $script:S | Add-Member -NotePropertyName Reboots -NotePropertyValue 0 -Force }
    Remove-Item (Join-Path $script:S.Local 'systeme-bloque.txt') -Force -ErrorAction SilentlyContinue
    if ($SansElevation -or [int]$script:S.Reboots -ge 3) {
        Add-Warning "$Why ; pas de redémarrage automatique (déjà $([int]$script:S.Reboots) redémarrage(s) pendant cette série) : la série continue."
        return
    }
    $script:S.Reboots = [int]$script:S.Reboots + 1
    Write-Step "$Why : redémarrage de la VM dans 20 s ($($script:S.Reboots)e fois). La série reprendra seule à l'ouverture de la session." Yellow
    Save-State
    Sync-Shared
    $script:Rebooting = $true
    $null = Restart-LabVm $Why
    $script:Rebooting = $false
    Add-Warning "$Why ; le redémarrage de la VM n'a pas eu lieu : la série continue."
}

function Format-Duration([double]$Seconds) {
    $m = [int][Math]::Round($Seconds / 60)
    if ($m -lt 60) { return "$m min" }
    return ('{0} h {1:D2}' -f [int][Math]::Floor($m / 60), ($m % 60))
}

# Nombre de tests Windows (non manuels) d'une technique, lu dans son fichier YAML.
function Get-TestCount([string]$Tech) {
    $yaml = Join-Path $AtomicRoot "atomics\$Tech\$Tech.yaml"
    if (-not (Test-Path $yaml)) { return -1 }
    $text = [IO.File]::ReadAllText($yaml)
    $count = 0
    foreach ($block in ($text -split '(?m)^- name:') | Select-Object -Skip 1) {
        if ($block -match '(?ms)supported_platforms:\s*\r?\n((?:\s+-\s*\S+\s*\r?\n)+)' -and $Matches[1] -match 'windows' -and
            $block -notmatch '(?m)^\s+name:\s*manual\s*$') { $count++ }
    }
    return $count
}

# ------------------------------------------------------------------ Rejeu des ratés
# Bilan d'une série : bilan-combine.xml pour un rejeu (la série d'origine, chaque test rejoué remplacé par son dernier
# résultat), sinon le bilan Atomic de la série complète.
function Get-SeriesRows([string]$Dir) {
    $combined = Join-Path $Dir 'bilan-combine.xml'
    if (Test-Path $combined) { try { return @(Import-Clixml $combined) } catch { } }
    $atomic = Get-ChildItem $Dir -Directory -Filter 'atomic-*' -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'bilan.xml') } | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($atomic) { try { return @(Import-Clixml (Join-Path $atomic.FullName 'bilan.xml')) } catch { } }
    return @()
}

# Test à refaire ? Les bilans récents le disent (ARejouer). Bilans plus anciens : rien vu, étape guidée non faite,
# erreur du lanceur, programme du test refusé au démarrage.
function Test-ToReplay($Row) {
    # Programme du test échoué de lui-même sans que Rempart ne voie rien : il a pourtant démarré, son lancement doit être vu.
    # (Bilans d'avant le 09/12 au soir : ARejouer y valait faux pour ces tests.)
    if ($Row.Level -eq 0 -and [string]$Row.Atomic -match 'échoué de lui-même') { return $true }
    if ($Row.PSObject.Properties['ARejouer'] -and $null -ne $Row.ARejouer) { return [bool]$Row.ARejouer }
    return ($Row.Level -eq 0 -and -not $Row.PrereqFailed) -or ([string]$Row.Atomic -match 'manuel non fait|erreur du lanceur|non démarré|arrêté par')
}

# Dossiers de séries : complet-<date>, rejeu-<date> (avec pilote) ; complet-sans-pilote-<date>, rejeu-sans-pilote-<date>.
function Test-SeriesFolder([string]$Name, [string]$Kind, [bool]$NoDriver) {
    if ($Name -notmatch '^(complet|rejeu)(-sans-pilote)?-(\d{8}-\d{6})$') { return $false }
    if ($Kind -and $Matches[1] -ne $Kind) { return $false }
    return [bool]$Matches[2] -eq $NoDriver
}
function Get-SeriesStamp([string]$Name) { return ($Name -replace '^.*-(\d{8}-\d{6})$', '$1') }

# Dernière série (complète ou rejeu) qui a un bilan, du même mode (avec ou sans pilote) : dossier partagé S:\ d'abord,
# puis la copie dans la VM.
function Find-ReplaySource([bool]$NoDriver) {
    $roots = @($outRoot)
    if (Test-Path 'S:\') { $roots = @('S:\') + $roots }
    $all = @(foreach ($root in $roots) {
            Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | Where-Object { Test-SeriesFolder $_.Name '' $NoDriver }
        })
    foreach ($d in ($all | Sort-Object @{ Expression = { Get-SeriesStamp $_.Name } } -Descending)) {
        if (@(Get-SeriesRows $d.FullName).Count) { return $d.FullName }
    }
    return ''
}

# Contrôle sans pilote (quelques secondes) : le noyau livre-t-il bien la ligne de commande des programmes très brefs, et le
# service a-t-il ouvert sa session ? Sans cela, une série sans pilote de 3 h ne mesurerait pas Rempart tel qu'il est.
function Invoke-LaunchCheck {
    $out = Join-Path $S.Local 'controle-sans-pilote.txt'
    if (-not (Test-Path $ServiceExe)) { return [pscustomobject]@{ Ok = $false; Text = 'impossible : Rempart n''est pas installé' } }
    try {
        [Console]::OutputEncoding = [Text.Encoding]::UTF8
        $cp = Start-LabProcess @{ FilePath = $ServiceExe; ArgumentList = '--launch-check'; NoNewWindow = $true; RedirectStandardOutput = $out } 60 { Update-Veille }
        if (-not (Wait-Lab $cp 60)) { Stop-Tree $cp.Id; return [pscustomobject]@{ Ok = $false; Text = 'ne finissait pas (1 min)' } }
    }
    catch { return [pscustomobject]@{ Ok = $false; Text = "impossible à lancer : $($_.Exception.Message)" } }
    $lines = @(Get-Content $out -Encoding UTF8 -ErrorAction SilentlyContinue)
    $lines | ForEach-Object { Write-Host "  $_" }
    $ok = [bool]($lines | Where-Object { $_ -match 'R\S{1,3}SULTAT : OK' })
    $eph = ($lines | Where-Object { $_ -match '\S{1,3}ph\S{1,3}m\S{1,3}res' } | Select-Object -First 1)
    $summary = if ($eph) { ($eph -replace '^.*\.\.\.\s*', '').Trim() } else { 'résultat illisible (controle-sans-pilote.txt)' }
    return [pscustomobject]@{ Ok = $ok; Text = $(if ($ok) { "OK - $summary" } else { "ÉCHEC - $summary (voir controle-sans-pilote.txt)" }) }
}

# Compte « comme le rapport » : un test a vraiment tourné s'il a été vu, ou s'il n'a rien donné sans excuse.
function Get-Score($Rows) {
    $ran = @($Rows | Where-Object { $_.Level -ge 1 -or ($_.Level -eq 0 -and -not $_.PrereqFailed) })
    return [pscustomobject]@{ Ran = $ran.Count; Seen = @($ran | Where-Object { $_.Level -ge 1 }).Count; Total = @($Rows).Count }
}

# Question avec compte à rebours : sans réponse, la valeur par défaut s'applique.
function Read-Choice([string]$Prompt, [int]$Seconds) {
    Write-Host ''
    Write-Host $Prompt -ForegroundColor Yellow
    $deadline = (Get-Date).AddSeconds($Seconds)
    $shown = -1
    try {
        while ((Get-Date) -lt $deadline) {
            Update-Veille
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)
                Write-Host ''
                if ($key.Key -eq 'Enter') { return '' }
                return ([string]$key.KeyChar).ToLowerInvariant()
            }
            $left = [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
            if ($left -ne $shown) {
                Write-Host ("`r  (choix par défaut dans {0,2} s)   " -f $left) -NoNewline -ForegroundColor DarkGray
                $shown = $left
            }
            Start-Sleep -Milliseconds 100
        }
    }
    catch { }
    Write-Host ''
    return ''
}

function Read-Pulse([string]$File) {
    $h = @{}
    try {
        foreach ($l in [IO.File]::ReadAllLines($File, [Text.Encoding]::UTF8)) {
            $i = $l.IndexOf('=')
            if ($i -gt 0) { $h[$l.Substring(0, $i)] = $l.Substring($i + 1) }
        }
    }
    catch { }
    return $h
}

# Reprise automatique : une tâche planifiée lance ce script en « chien de garde » (-Veille) à l'ouverture de la session
# ET toutes les 5 minutes. Chaque fois, c'est un programme neuf, lancé par Windows : il marche même si toutes les fenêtres
# de la série sont figées ou mises en pause. Si la série tourne normalement, il s'arrête aussitôt ; si elle est arrêtée
# (VM redémarrée, fenêtre fermée) ou ne donne plus signe de vie depuis 12 minutes, il la ferme et la relance au test suivant.
# Créée par un petit programme à part : si Rempart s'en méfie et le bloque, la série continue quand même.
function Set-ResumeTask([bool]$On) {
    if ($SansElevation) { return }
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $helper = Join-Path $script:S.Local 'reprise-auto.ps1'
    $code = if ($On) {
        @"
`$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Minimized -ExecutionPolicy Bypass -File "$PSCommandPath" -Veille -Reprise "$($script:S.Local)"'
`$t1 = New-ScheduledTaskTrigger -AtLogOn -User '$user'
`$t1.Delay = 'PT45S'
`$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3)
`$p = New-ScheduledTaskPrincipal -UserId '$user' -LogonType Interactive -RunLevel Highest
# 4 minutes au plus par passage, et jamais « une instance figée bloque toutes les suivantes » (le 04/12, IgnoreNew + durée
# illimitée : le premier chien de garde figé a désarmé tous les autres).
`$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -MultipleInstances Parallel
try { `$s.CimInstanceProperties.Item('MultipleInstances').Value = 3 } catch { }
Register-ScheduledTask -TaskName '$TaskName' -Action `$a -Trigger `$t1, `$t2 -Principal `$p -Settings `$s -Force -ErrorAction Stop | Out-Null
`$sa = New-ScheduledTaskAction -Execute '$env:SystemRoot\System32\cmd.exe' -Argument '/d /c "$SecoursCmd"'
`$st = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Days 3)
`$sp = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
`$ss = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -MultipleInstances Parallel -Priority 1
try { Register-ScheduledTask -TaskName '$SecoursTask' -Action `$sa -Trigger `$st -Principal `$sp -Settings `$ss -Force -ErrorAction Stop | Out-Null } catch { exit 2 }
"@
    }
    else {
        @"
Unregister-ScheduledTask -TaskName '$TaskName' -Confirm:`$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName '$SecoursTask' -Confirm:`$false -ErrorAction SilentlyContinue
"@
    }
    try {
        [IO.File]::WriteAllText($helper, $code, (New-Object Text.UTF8Encoding($true)))
        $p = Start-LabProcess @{ FilePath = 'powershell.exe'; WindowStyle = 'Hidden'
            ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$helper`"") } 30 { Update-Veille }
        if (-not (Wait-Lab $p 30)) { Stop-Tree $p.Id; throw 'pas de réponse en 30 s' }
        $secoursFailed = $On -and $p.ExitCode -eq 2
        if ($On -and $p.ExitCode -ne 0 -and -not $secoursFailed) { throw "code $($p.ExitCode)" }
        if ($On) {
            Start-Sleep -Seconds 4
            if (-not (Test-Path (Join-Path $env:SystemRoot "System32\Tasks\$TaskName"))) { throw 'tâche retirée juste après sa création (par Rempart ?)' }
            Write-Step 'Reprise automatique prête : chien de garde toutes les 5 minutes, et reprise seule après un redémarrage de la VM.' DarkGreen
            if ($secoursFailed -or -not (Test-Path (Join-Path $env:SystemRoot "System32\Tasks\$SecoursTask"))) {
                Add-Warning 'Secours de dernier recours (tâche SYSTEM) indisponible : si toute la VM se fige, seul l''homme mort interne la redémarrera.'
            }
            else { Write-Step 'Secours prêt : si plus rien ne bouge pendant 10 à 20 minutes, la VM redémarre seule et la série reprend au test suivant.' DarkGreen }
        }
    }
    catch {
        if ($On) { Add-Warning "Reprise automatique et chien de garde indisponibles ($($_.Exception.Message)) : si la série se fige ou si la VM redémarre, relance tout-tester.cmd, il reprendra où il en était." }
    }
    finally { Remove-Item $helper -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------------ Chien de garde (tâche planifiée)
# Une seule série à la fois : la fenêtre principale garde ce verrou tant qu'elle vit (Windows le libère si elle est fermée).
$MutexName = if ($SansElevation) { 'Local\RempartToutTester' } else { 'Global\RempartToutTester' }
function Get-LabMutex([Threading.Mutex]$Mutex, [int]$Milliseconds) {
    try { return $Mutex.WaitOne($Milliseconds) } catch [Threading.AbandonedMutexException] { return $true }
}

if ($Veille) {
    if (-not $Reprise -or -not (Test-Path (Join-Path $Reprise 'etat.xml'))) { exit 0 }
    $state = $null
    try { $state = Import-Clixml (Join-Path $Reprise 'etat.xml') } catch { }
    if (-not $state -or $state.Fini) { exit 0 }
    $journalFile = Join-Path $Reprise 'journal.txt'
    function Write-Veille([string]$Text) {
        try { Add-Content -Path $journalFile -Value ('{0:dd/MM HH:mm:ss}  [chien de garde] {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { }
    }
    $mutex = New-Object Threading.Mutex($false, $MutexName)
    $own = Get-LabMutex $mutex 0
    if (-not $own) {
        # La fenêtre principale existe : donne-t-elle (elle ou le lanceur) encore signe de vie ?
        $v = Read-Pulse (Join-Path $Reprise 'veille.txt')
        $b = Read-Pulse (Join-Path $Reprise 'battement.txt')
        $ages = @(foreach ($h in $v, $b) { if ($h['utc']) { ([DateTime]::UtcNow.Ticks - [long]$h['utc']) / 6e8 } })
        $age = if ($ages.Count) { ($ages | Measure-Object -Minimum).Minimum } else { 999 }
        if ($age -lt 12) { exit 0 }
        Write-Veille ('Plus aucun signe de vie de la série depuis {0:N0} min (fenêtres figées ou mises en pause) : fermeture et reprise au test suivant.' -f $age)
        foreach ($id in @($v['pid'], $v['garde'], $b['lanceur'], $b['etape'])) { if ($id) { $null = Stop-LabTree ([int]('0' + $id)) } }
        $own = Get-LabMutex $mutex 20000
        if (-not $own) {
            # Impossible de fermer la série figée (Windows saturé) : redémarrage de la VM, la série reprendra à l'ouverture de session.
            $reboots = if ($state.PSObject.Properties['Reboots']) { [int]$state.Reboots } else { 0 }
            if ($reboots -ge 3) { Write-Veille 'Série figée impossible à fermer, et déjà 3 redémarrages pendant cette série : abandon.'; exit 1 }
            $state | Add-Member -NotePropertyName Reboots -NotePropertyValue ($reboots + 1) -Force
            try { $state | Export-Clixml (Join-Path $Reprise 'etat.xml') -Depth 5 -Encoding UTF8 } catch { }
            Write-Veille 'Série figée impossible à fermer : redémarrage de la VM.'
            $null = Restart-LabVm 'série de tests figée'
            exit 1
        }
    }
    $mutex.ReleaseMutex()
    $mutex.Dispose()
    # Aucune fenêtre principale (VM redémarrée, fenêtre fermée, série figée fermée) : la série est relancée, visible.
    Write-Veille 'Relance de la série au test suivant.'
    try { $null = Start-LabProcess @{ FilePath = 'powershell.exe'; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Reprise', "`"$Reprise`"") } 60 }
    catch { Write-Veille "Relance impossible : $($_.Exception.Message)" }
    exit 0
}

$script:MainMutex = New-Object Threading.Mutex($false, $MutexName)
if (-not (Get-LabMutex $script:MainMutex 0)) {
    Write-Host 'Une série de tests est déjà en cours dans une autre fenêtre : rien à faire ici.' -ForegroundColor Yellow
    Start-Sleep -Seconds 8
    exit 0
}

# ------------------------------------------------------------------ Nouvelle série ou reprise ?
if (-not $Reprise -and -not $Nouvelle -and -not $Techniques) {
    $kind = if ($Rejouer) { 'rejeu' } else { 'complet' }
    $unfinished = Get-ChildItem $outRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { (Test-SeriesFolder $_.Name $kind ([bool]$SansPilote)) -and (Test-Path (Join-Path $_.FullName 'etat.xml')) -and $_.LastWriteTime -gt (Get-Date).AddHours(-48) } |
        Sort-Object LastWriteTime | Select-Object -Last 1
    if ($unfinished) {
        $old = $null
        try { $old = Import-Clixml (Join-Path $unfinished.FullName 'etat.xml') } catch { }
        if ($old -and -not $old.Fini) {
            $answer = Read-Choice ("Une série commencée le {0:dd/MM à HH:mm} n'est pas finie. Entrée (ou rien) = la REPRENDRE où elle en était, N = en commencer une nouvelle" -f [datetime]$old.RunStart) 30
            if ($answer -ne 'n') { $Reprise = $unfinished.FullName }
        }
    }
}

$S = $null
if ($Reprise) {
    try { $S = Import-Clixml (Join-Path $Reprise 'etat.xml') } catch { $S = $null }
    if (-not $S -or $S.Fini) {
        Write-Host "Rien à reprendre dans $Reprise (série finie ou introuvable)." -ForegroundColor Yellow
        if ($S) { $script:S = $S; Set-ResumeTask $false }
        Start-Sleep -Seconds 5
        exit 0
    }
    if ([datetime]$S.RunStart -lt (Get-Date).AddHours(-48)) {
        Write-Host 'Série interrompue depuis plus de 48 h : abandonnée.' -ForegroundColor Yellow
        $S.Fini = $true; $script:S = $S; Save-State; Set-ResumeTask $false
        Start-Sleep -Seconds 5
        exit 0
    }
}
else {
    # Rejeu : la liste des tests à refaire est lue AVANT de créer le dossier (rien à refaire = rien à créer).
    $replay = $null
    if ($Rejouer) {
        $from = if ($Source) { $Source } else { Find-ReplaySource ([bool]$SansPilote) }
        # Un rejeu garde le mode de sa série d'origine (une série sans pilote se rejoue sans pilote).
        if ($from -and (Split-Path $from -Leaf) -match '-sans-pilote-') { $SansPilote = [switch]$true }
        $baseRows = if ($from) { @(Get-SeriesRows $from) } else { @() }
        if (-not $baseRows.Count) {
            $mode = if ($SansPilote) { ' sans pilote' } else { '' }
            Write-Host "Aucune série$mode avec un bilan Atomic trouvée$(if ($from) { " dans $from" } else { ' dans S:\ ni dans ' + $outRoot }) : rien à rejouer." -ForegroundColor Yellow
            Write-Host $(if ($SansPilote) { 'Lance d''abord une série complète sans pilote (SANS-PILOTE\2-tout-tester-sans-pilote.cmd).' } else { 'Lance d''abord une série complète (tout-tester.cmd).' }) -ForegroundColor Yellow
            Read-Host 'Appuie sur Entrée pour fermer' | Out-Null
            exit 0
        }
        $todo = @($baseRows | Where-Object { Test-ToReplay $_ })
        $before = Get-Score $baseRows
        if (-not $todo.Count) {
            Write-Host ('Série {0} : {1}/{2} tests vus par Rempart, aucun test à rejouer.' -f (Split-Path $from -Leaf), $before.Seen, $before.Ran) -ForegroundColor Green
            Read-Host 'Appuie sur Entrée pour fermer' | Out-Null
            exit 0
        }
        $techs = @()
        foreach ($row in $todo) { $tech = $row.Tag -replace '-\d+$', ''; if ($techs -notcontains $tech) { $techs += $tech } }
        $replay = [pscustomobject]@{ Source = $from; Techniques = $techs; Tests = (@($todo | ForEach-Object { $_.Tag }) -join ',') }
    }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $prefix = $(if ($replay) { 'rejeu' } else { 'complet' }) + $(if ($SansPilote) { '-sans-pilote' } else { '' })
    $local = Join-Path $outRoot "$prefix-$stamp"
    New-Item -ItemType Directory -Force $local | Out-Null
    $S = [pscustomobject]@{
        Local = $local; Shared = $(if (-not $Sortie -and (Test-Path 'S:\')) { Join-Path 'S:\' "$prefix-$stamp" } else { '' })
        RunStart = (Get-Date); Profil = ''; Techniques = @(); Fire = $null; LabSim = $null; AtomicDone = $false; AtomicRestarts = 0
        Warnings = @(); Reprises = 0; Fini = $false; Tests = 'tous'; Rejeu = $null; SansPilote = [bool]$SansPilote; Controle = ''
    }
    if ($replay) {
        # Rejeu : ni pare-feu ni banc d'essai (ils étaient réussis), seulement les tests Atomic à refaire.
        $S.Profil = 'rejeu'; $S.Techniques = @($replay.Techniques); $S.Tests = $replay.Tests; $S.Rejeu = $replay
        $S.Fire = [pscustomobject]@{ Ok = 0; Ko = 0; Text = 'non refait (rejeu des tests Atomic ratés seulement)' }
        $S.LabSim = [pscustomobject]@{ Text = 'non refait (rejeu des tests Atomic ratés seulement)'; Failed = @(); Report = '' }
    }
}
if (-not $S.PSObject.Properties['Reboots']) { $S | Add-Member -NotePropertyName Reboots -NotePropertyValue 0 -Force }
foreach ($field in @(@('Tests', 'tous'), @('Rejeu', $null), @('SansPilote', $false), @('Controle', ''))) {
    if (-not $S.PSObject.Properties[$field[0]]) { $S | Add-Member -NotePropertyName $field[0] -NotePropertyValue $field[1] -Force }
}
# Le mode d'une série reprise est celui de son départ (la reprise automatique ne le repasse pas en paramètre).
$SansPilote = [switch][bool]$S.SansPilote
$ReplayCmd = if ($S.SansPilote) { 'SANS-PILOTE\3-rejouer-rates-sans-pilote.cmd' } else { 'rejouer-rates.cmd' }
$script:S = $S
$script:Journal = Join-Path $S.Local 'journal.txt'
Remove-Item (Join-Path $S.Local 'systeme-bloque.txt') -Force -ErrorAction SilentlyContinue
Update-Veille
Start-Transcript -Path (Join-Path $S.Local 'console.txt') -Append -Force | Out-Null

try {
    if ($Reprise) {
        $S.Reprises++
        Write-Banner "REPRISE DE LA SÉRIE INTERROMPUE (commencée le $('{0:dd/MM à HH:mm}' -f [datetime]$S.RunStart))"
        $answer = Read-Choice 'Reprise dans 20 s, sans refaire ce qui est déjà fait. Tape N pour l''abandonner.' 20
        if ($answer -eq 'n') {
            Write-Step 'Série abandonnée à ta demande.' Yellow
            return
        }
    }
    elseif ($S.Rejeu) {
        $list = @($S.Tests -split ',')
        Write-Banner "REMPART - REJEU DES TESTS RATÉS$(if ($S.SansPilote) { ' SANS PILOTE' }) ($($list.Count) test(s), environ $(Format-Duration ($list.Count * $SecondsPerTest + 120)))"
        Write-Step "Série d'origine : $($S.Rejeu.Source)"
        Write-Step "Tests rejoués   : $($list -join ', ')"
        if ($list -contains 'T1003.001-5') {
            Write-Step 'T1003.001-5 est une étape guidée : une fenêtre te dira quoi faire, c''est toi qui cliques (rien n''est automatisé).' Yellow
        }
        Write-Step 'Ne réponds à aucune alerte de Rempart pendant le rejeu.'
    }
    else {
        Write-Banner $(if ($S.SansPilote) { 'REMPART - TOUS LES TESTS, SANS PILOTE (comme chez les utilisateurs)' } else { 'REMPART - TOUS LES TESTS EN UNE SEULE FOIS' })
        Write-Step 'Tu peux partir : tout s''enchaîne seul, même si Rempart met un test en pause ou si la VM redémarre.'
        Write-Step 'Ne réponds à aucune alerte de Rempart pendant la série.'
    }
    Write-Step "Résultats : $(if ($S.Shared) { "$($S.Shared) (copie : $($S.Local))" } else { $S.Local })"
    Save-State
    Initialize-Secours (-not $Reprise)
    Set-ResumeTask $true
    if (-not $SansElevation) {
        # Homme mort interne : cette fenêtre figée 15 minutes (même si plus aucun programme ne démarre) = redémarrage de la VM.
        try {
            [RempartLab.Proc]::StartWatchdog(900, $SecoursDir, 3, $script:Journal,
                'Rempart - labo : la série de tests ne donnait plus signe de vie depuis 15 minutes. Redémarrage de secours ; la série reprendra au test suivant.')
        }
        catch { }
    }

    # ------------------------------------------------------------------ Vérifications (à chaque départ, reprise comprise)
    $svc = Get-Service Rempart -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running' -and -not $SansElevation) {
        Write-Step 'Service Rempart arrêté : démarrage…' Yellow
        try { Start-Service Rempart -ErrorAction Stop; Start-Sleep -Seconds 10; $svc.Refresh() } catch { }
    }
    if (-not $svc -or $svc.Status -ne 'Running') { Add-Warning 'Le service Rempart ne tourne pas : les tests ne mesureront rien.' }

    $drvService = Get-Service RempartDrv -ErrorAction SilentlyContinue
    $drvLoaded = (-not $SansElevation) -and $drvService -and ((& fltmc.exe filters 2>$null) -match 'RempartDrv')
    if ($S.SansPilote) {
        # Série sans pilote : le pilote de test ne doit pas être chargé (il ne redémarre jamais seul avec la VM).
        if ($drvLoaded) {
            Write-Host ''
            Write-Host 'Le pilote noyau de Rempart est CHARGÉ : une série « sans pilote » ne mesurerait pas ce que les utilisateurs auront.' -ForegroundColor Red
            Write-Host 'Lance d''abord SANS-PILOTE\1-installer-labo-sans-pilote.cmd (il retire le pilote de la VM), puis relance cette série.' -ForegroundColor Yellow
            Write-Host 'Rien n''a été testé.' -ForegroundColor Yellow
            $S.Fini = $true; Save-State; Set-ResumeTask $false; Clear-Secours
            $script:SansRapport = $true
            if (-not $Reprise) { Read-Host 'Appuie sur Entrée pour fermer' | Out-Null }
            return
        }
        Write-Step 'Série SANS pilote noyau : Rempart tel que les utilisateurs l''installent.' Green
        if (-not $SansElevation) {
            Write-Step 'Contrôle des lancements sans pilote (quelques secondes)…' Cyan
            $check = Invoke-LaunchCheck
            $S.Controle = $check.Text
            Save-State
            if ($check.Ok) { Write-Step "Contrôle : $($check.Text)" Green }
            else {
                Add-Warning "Contrôle des lancements sans pilote en échec au départ : $($check.Text). Les programmes très brefs risquent de passer inaperçus : la mesure ne reflète pas ce que Rempart sait faire."
                if (-not $Reprise) {
                    $answer = Read-Choice ">>> Contrôle en ÉCHEC ($($check.Text)). Entrée (ou rien) = continuer quand même, N = arrêter ici" 60
                    if ($answer -eq 'n') {
                        Write-Step 'Série arrêtée à ta demande : rien n''a été testé.' Yellow
                        $S.Fini = $true; Save-State; Set-ResumeTask $false; Clear-Secours
                        $script:SansRapport = $true
                        return
                    }
                }
            }
        }
    }
    elseif (-not $SansElevation -and $drvService -and -not $drvLoaded) {
        # Pilote noyau : il ne redémarre pas tout seul avec la VM.
        Write-Step 'Chargement du pilote noyau Rempart (20 s)…' Cyan
        & fltmc.exe load RempartDrv | Out-Null
        Start-Sleep -Seconds 20
    }
    elseif (-not $SansElevation -and -not $drvService) {
        Add-Warning 'Pilote noyau absent de la VM : cette série tourne sans pilote. Pour une série sans pilote rangée à part (et rejouable à part), utilise SANS-PILOTE\2-tout-tester-sans-pilote.cmd.'
    }

    # Defender : le labo ne change jamais ses réglages. Actif, il peut arrêter certains tests AVANT Rempart (« Accès refusé »
    # au lancement) : ces tests sont notés « arrêté par Defender », ne comptent ni pour ni contre Rempart, et se rejouent
    # avec rejouer-rates.cmd. Au départ d'une nouvelle série, on propose de le couper soi-même dans Sécurité Windows.
    $mpState = Get-DefenderState
    if (-not $Reprise -and -not $SansElevation -and -not $SansAtomic -and $mpState.RealTime) {
        Write-Host ''
        Write-Host 'Microsoft Defender est actif dans cette VM : il peut arrêter certains tests avant Rempart.' -ForegroundColor Yellow
        Write-Host '  Pour une mesure juste, coupe-le toi-même : Sécurité Windows > Protection contre les virus et menaces >' -ForegroundColor Gray
        Write-Host '  Gérer les paramètres > Protection en temps réel : Désactivé.' -ForegroundColor Gray
        $null = Read-Choice '>>> Appuie sur Entrée quand c''est fait (sans réponse, la série continue avec Defender actif).' 120
        $mpState = Get-DefenderState
    }
    if ($mpState.RealTime) { Add-Warning 'Windows Defender est actif dans la VM : il peut arrêter certains tests avant Rempart (ils seront notés « arrêté par Defender »).' }
    if (-not $SansElevation) {
        $sentOn = $true
        try { $sentOn = [bool](Get-Content 'C:\ProgramData\Rempart\sentinels.json' -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).enabled } catch { }
        if ($sentOn) { Add-Warning 'Les sentinelles patrouillaient pendant la série : elles peuvent fausser un peu la mesure (page Sentinelles pour les mettre au repos).' }
    }

    $atomicOk = Test-Path (Join-Path $AtomicRoot 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1')
    if (-not $atomicOk -and -not $SansAtomic) { Add-Warning "Atomic Red Team introuvable dans $AtomicRoot : seule la partie Rempart (pare-feu + banc d'essai) sera testée." }

    # ------------------------------------------------------------------ Profil (nouvelle série seulement)
    if (-not $S.Profil) {
        $p = $Profil.Trim().ToLowerInvariant()
        if ($Techniques) { $p = 'essai' }
        elseif (-not $Profiles.Contains($p) -and $atomicOk -and -not $SansAtomic) {
            $est = @{}
            foreach ($name in $Profiles.Keys) {
                $n = 0
                foreach ($t in $Profiles[$name]) { $c = Get-TestCount $t; if ($c -gt 0) { $n += $c } }
                $est[$name] = $n
            }
            Write-Host ''
            Write-Host ('  1 = Essentiel : {0} techniques, {1} tests, environ {2}' -f $Profiles['essentiel'].Count, $est['essentiel'],
                    (Format-Duration ($est['essentiel'] * $SecondsPerTest + 300))) -ForegroundColor White
            Write-Host ('  2 = Complet   : {0} techniques, {1} tests, environ {2}' -f $Profiles['complet'].Count, $est['complet'],
                    (Format-Duration ($est['complet'] * $SecondsPerTest + 300))) -ForegroundColor White
            $answer = Read-Choice '>>> Tape 1 ou 2 (Entrée ou rien = 2, Complet). Ensuite, tu peux partir.' 30
            $p = if ($answer -eq '1') { 'essentiel' } else { 'complet' }
        }
        elseif (-not $Profiles.Contains($p)) { $p = 'complet' }
        $S.Profil = $p
        $S.Techniques = if ($Techniques) { @($Techniques -split '[,; ]+' | Where-Object { $_ }) } else { @($Profiles[$p]) }
        Save-State
    }
    Write-Step "Profil : $($S.Profil) ($(@($S.Techniques).Count) techniques Atomic)" Green
    Sync-Shared

    # ------------------------------------------------------------------ 1. Pare-feu
    if (-not $SansParefeu -and -not $S.Fire) {
        Write-Banner 'ÉTAPE 1/3 : PARE-FEU (20 secondes)'
        $out = Join-Path $S.Local 'parefeu.txt'
        if (Test-Path $ServiceExe) {
            [Console]::OutputEncoding = [Text.Encoding]::UTF8
            try {
                $fp = Start-LabProcess @{ FilePath = $ServiceExe; ArgumentList = '--firewall-check'; NoNewWindow = $true; RedirectStandardOutput = $out } 60 { Update-Veille }
                if (-not (Wait-Lab $fp 180)) { Stop-Tree $fp.Id; Add-Warning 'La vérification du pare-feu ne finissait pas (3 min) : arrêtée.' }
            }
            catch { Add-Warning "Vérification du pare-feu impossible à lancer : $($_.Exception.Message)" }
            $lines = @(Get-Content $out -Encoding UTF8 -ErrorAction SilentlyContinue)
            $lines | ForEach-Object { Write-Host $_ }
            $ok = @($lines | Where-Object { $_ -match '^\s*R\S{1,3}USSI' }).Count
            $ko = @($lines | Where-Object { $_ -match '^\s*\S{1,3}CHEC\b' }).Count
            $S.Fire = [pscustomobject]@{ Ok = $ok; Ko = $ko; Text = $(if ($ko -eq 0 -and $ok -gt 0) { "$ok/$ok vérifications réussies" } else { "$ok réussie(s), $ko ÉCHEC(S)" }) }
        }
        else {
            $S.Fire = [pscustomobject]@{ Ok = 0; Ko = 0; Text = 'non testé (Rempart n''est pas installé dans C:\Program Files\Rempart)' }
        }
        Write-Step "Pare-feu : $($S.Fire.Text)" $(if ($S.Fire.Ko -eq 0 -and $S.Fire.Ok -gt 0) { 'Green' } else { 'Yellow' })
        Save-State; Sync-Shared
    }

    # ------------------------------------------------------------------ 2. Banc d'essai
    if (-not $SansLabSim -and -not $S.LabSim) {
        Write-Banner 'ÉTAPE 2/3 : BANC D''ESSAI REMPART (12 scénarios, 2 minutes)'
        $labDir = Join-Path $S.Local 'banc-essai'
        if (Test-Path $LabSimExe) {
            $env:REMPART_LAB_OUT = $labDir
            # Sortie gardée dans un fichier : si le banc d'essai s'arrête tout de suite, on saura pourquoi.
            $labOut = Join-Path $S.Local 'banc-essai-console.txt'
            $lp = $null
            try {
                $lp = Start-LabProcess @{ FilePath = $LabSimExe; NoNewWindow = $true; RedirectStandardOutput = $labOut } 60 { Update-Veille }
                if (-not (Wait-Lab $lp 900)) { Stop-Tree $lp.Id; Add-Warning 'Le banc d''essai ne finissait pas (15 min) : arrêté, la série continue.' }
            }
            catch { Add-Warning "Banc d'essai impossible à lancer : $($_.Exception.Message)" }
            Remove-Item Env:REMPART_LAB_OUT -ErrorAction SilentlyContinue
            Get-Content $labOut -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
            Start-Sleep -Seconds 3   # laisse Rempart finir sa dernière réaction
            $report = Get-ChildItem $labDir -Filter 'rapport-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
            $bilan = if ($report) { (Select-String -Path $report.FullName -Pattern '^Bilan :' -Encoding UTF8 | Select-Object -Last 1).Line } else { '' }
            $failedLines = if ($report) { @(Select-String -Path $report.FullName -Pattern '^ÉCHEC' -Encoding UTF8 | ForEach-Object { $_.Line }) } else { @() }
            $why = ''
            if (-not $bilan) {
                $code = if ($lp -and $lp.HasExited) { try { $lp.ExitCode } catch { '?' } } else { '?' }
                $last = @(Get-Content $labOut -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_.Trim() }) | Select-Object -Last 1
                $why = " (arrêté avec le code $code$(if ($last) { " : $($last.Trim())" }) ; sortie dans banc-essai-console.txt)"
            }
            $S.LabSim = [pscustomobject]@{ Text = $(if ($bilan) { $bilan -replace '^Bilan :\s*', '' } else { "rapport introuvable$why" }); Failed = $failedLines
                Report = $(if ($report) { "banc-essai\$($report.Name)" } else { '' }) }
        }
        else {
            $S.LabSim = [pscustomobject]@{ Text = "non testé ($LabSimExe absent : lance d'abord setup-lab.ps1)"; Failed = @(); Report = '' }
        }
        Write-Step "Banc d'essai : $($S.LabSim.Text)" $(if (@($S.LabSim.Failed).Count -eq 0) { 'Green' } else { 'Yellow' })
        Save-State; Sync-Shared
    }

    # ------------------------------------------------------------------ 3. Atomic Red Team
    if (-not $SansAtomic -and $atomicOk -and -not $S.AtomicDone) {
        $techList = @($S.Techniques)
        $total = 0
        if ($S.Tests -and $S.Tests -ne 'tous') { $total = @($S.Tests -split ',').Count }
        else { foreach ($t in $techList) { $c = Get-TestCount $t; if ($c -gt 0) { $total += $c } } }
        Write-Banner ("ÉTAPE 3/3 : ATOMIC RED TEAM ({0} techniques, {1} tests, environ {2})" -f $techList.Count, $total, (Format-Duration ($total * $SecondsPerTest)))
        Write-Step 'Le lanceur s''ouvre dans une autre fenêtre, surveillé par un « garde » (fenêtre réduite). Cette fenêtre-ci les surveille tous les deux.'
        $garde = Join-Path $PSScriptRoot 'garde-atomic.ps1'
        $pulseFile = Join-Path $S.Local 'battement.txt'
        $stopFile = Join-Path $S.Local 'arret-demande.txt'
        $blockedFlag = Join-Path $S.Local 'systeme-bloque.txt'
        $lastStall = $null
        $sw = [Diagnostics.Stopwatch]::StartNew()

        while (-not $S.AtomicDone) {
            # Série déjà commencée (garde tombé, VM redémarrée…) : reprise au test suivant.
            $resumeDir = Get-ChildItem $S.Local -Directory -Filter 'atomic-*' -ErrorAction SilentlyContinue |
                Where-Object { Test-Path (Join-Path $_.FullName 'plan.xml') } | Sort-Object LastWriteTime | Select-Object -Last 1
            $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$garde`"", '-TimeoutSeconds', $TimeoutSeconds,
                '-PassageAuto', 120, '-RepriseAuto', 10, '-Dossier', "`"$($S.Local)`"")
            if ($resumeDir) {
                $list += @('-Reprise', "`"$($resumeDir.FullName)`"")
                Write-Step "Reprise de la série Atomic au test suivant ($($resumeDir.Name))." Yellow
            }
            else {
                $list += @('-Techniques', ($techList -join ','), '-Tests', "`"$($S.Tests)`"", '-Enchaine', '-Sortie', "`"$($S.Local)`"", '-Nom', 'atomic')
                if ($S.Shared) { $list += @('-Partage', "`"$($S.Shared)`"") }
            }
            if ($SansElevation) { $list += @('-AtomicRoot', "`"$AtomicRoot`"") }
            Remove-Item $pulseFile -Force -ErrorAction SilentlyContinue
            try { $g = Start-LabProcess @{ FilePath = 'powershell.exe'; ArgumentList = $list; WindowStyle = 'Minimized' } 60 { Update-Veille } }
            catch {
                Invoke-LabReboot "Windows ne démarre plus de programme (garde impossible à lancer : $($_.Exception.Message))"
                $S.AtomicRestarts++
                Save-State
                if ($S.AtomicRestarts -gt 12) { Add-Warning 'Le lanceur Atomic s''est arrêté trop souvent (12 fois) : série Atomic abandonnée, le rapport montre ce qui a été fait.'; $S.AtomicDone = $true }
                Start-Sleep -Seconds 30
                continue
            }
            $script:GuardPid = $g.Id
            Update-Veille
            $stalled = $false
            $nextNews = 60
            $lastPulse = ''
            $silent = [Diagnostics.Stopwatch]::StartNew()
            while (-not $g.WaitForExit(2000)) {
                Update-Veille
                $b = Read-Pulse $pulseFile
                if ($b['utc'] -and $b['utc'] -ne $lastPulse) { $lastPulse = $b['utc']; $silent.Restart() }
                # Le garde ne s'occupe plus de rien depuis 10 minutes (figé ou mis en pause) : on reprend la main.
                if ($silent.Elapsed.TotalMinutes -ge 10) {
                    Write-Step 'Plus aucun signe de vie du lanceur ni du garde depuis 10 min : fermeture et reprise au test suivant.' Yellow
                    Stop-Tree $g.Id
                    if ($b['etape']) { Stop-Tree ([int]('0' + $b['etape'])) }
                    if ($b['lanceur']) { Stop-Tree ([int]('0' + $b['lanceur'])) }
                    $stalled = $true
                    break
                }
                if ($sw.Elapsed.TotalSeconds -ge $nextNews) {
                    $nextNews += 60
                    $done = 0
                    $dir = Get-ChildItem $S.Local -Directory -Filter 'atomic-*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
                    if ($dir -and (Test-Path (Join-Path $dir.FullName 'bilan.xml'))) { try { $done = @(Import-Clixml (Join-Path $dir.FullName 'bilan.xml')).Count } catch { } }
                    $left = [Math]::Max(0, $total - $done)
                    Write-Host ("  … {0:HH:mm} : {1} test(s) sur {2} terminés, encore environ {3}" -f (Get-Date), $done, $total, (Format-Duration ($left * $SecondsPerTest))) -ForegroundColor DarkGray
                }
            }

            $b = Read-Pulse $pulseFile
            if ($b['etat'] -eq 'fini') { $S.AtomicDone = $true; break }
            if (Test-Path $stopFile) { Write-Step 'Série Atomic arrêtée à ta demande (bouton « Arrêter là »).' Yellow; $S.AtomicDone = $true; break }
            $script:GuardPid = 0
            if ((Test-Path $blockedFlag) -or $b['etat'] -eq 'bloque') {
                Invoke-LabReboot 'Windows ne démarre plus de programme (signalé par le lanceur ou le garde)'
            }
            elseif ($stalled -and $lastStall -and ((Get-Date) - $lastStall).TotalMinutes -lt 30) {
                Invoke-LabReboot 'La série s''est figée deux fois en moins de 30 minutes'
            }
            if ($stalled) { $lastStall = Get-Date }
            $S.AtomicRestarts++
            Save-State
            if ($S.AtomicRestarts -gt 12) { Add-Warning 'Le lanceur Atomic s''est arrêté trop souvent (12 fois) : série Atomic abandonnée, le rapport montre ce qui a été fait.'; $S.AtomicDone = $true; break }
            # Lanceur encore là sans son garde : on le ferme avant d'en relancer un (jamais deux lanceurs à la fois).
            if ($b['etape']) { Stop-Tree ([int]('0' + $b['etape'])) }
            if ($b['lanceur']) { Stop-Tree ([int]('0' + $b['lanceur'])) }
            Write-Step "Le garde s'est arrêté avant la fin de la série : reprise dans 10 s ($($S.AtomicRestarts)e fois)." Yellow
            Start-Sleep -Seconds 10
        }
        Save-State; Sync-Shared
    }
}
finally {
  if ($script:Rebooting) { Save-State }   # redémarrage en cours : la série n'est pas finie, elle reprendra
  elseif ($script:SansRapport) {
    # Série arrêtée avant le premier test (pilote chargé, contrôle refusé) : rien à rapporter.
    try { [RempartLab.Proc]::KeepAwake($false) } catch { }
    try { Stop-Transcript | Out-Null } catch { }
    Sync-Shared
  }
  else {
    # ------------------------------------------------------------------ Rapport global
    Clear-Secours
    $S.Fini = $true
    $end = Get-Date
    $techList = @($S.Techniques)
    $r = New-Object System.Collections.Generic.List[string]
    $r.Add($(if ($S.Rejeu) { 'REMPART - REJEU DES TESTS RATÉS' } else { 'REMPART - BILAN DE TOUS LES TESTS' }) + $(if ($S.SansPilote) { ' (SANS PILOTE)' } else { '' }))
    $r.Add('=================================')
    $r.Add(('Date      : {0:dd/MM/yyyy HH:mm} -> {1:dd/MM HH:mm} ({2}){3}' -f [datetime]$S.RunStart, $end, (Format-Duration ($end - [datetime]$S.RunStart).TotalSeconds),
            $(if ($S.Reprises) { " - reprise $($S.Reprises) fois après une interruption" } else { '' })))
    $r.Add("Profil    : $($S.Profil) ($($techList.Count) techniques Atomic)")
    if (Test-Path $ServiceExe) {
        $dll = Get-Item ($ServiceExe -replace '\.exe$', '.dll') -ErrorAction SilentlyContinue
        if ($dll) { $r.Add(('Rempart   : {0}, compilé le {1:dd/MM/yyyy HH:mm}' -f $dll.VersionInfo.FileVersion, $dll.LastWriteTime)) }
    }
    $drv = if (-not (Get-Service RempartDrv -ErrorAction SilentlyContinue)) { 'non installé' } elseif ((& fltmc.exe filters 2>$null) -match 'RempartDrv') { 'chargé' } else { 'installé mais non chargé' }
    if ($S.SansPilote) { $drv = "$drv - série SANS pilote, comme chez les utilisateurs" }
    $r.Add("Pilote    : $drv")
    if ($S.Controle) { $r.Add("Contrôle  : lancements sans pilote $($S.Controle) (au départ)") }
    $r.Add("Defender  : $((Get-DefenderState).Text) (à la fin)")
    $r.Add('')
    $r.Add('EN UN COUP D''OEIL')
    $r.Add('  Pare-feu ........... ' + $(if ($S.Fire) { $S.Fire.Text } elseif ($SansParefeu) { 'non demandé' } else { 'pas encore fait (série interrompue)' }))
    $r.Add('  Banc d''essai ....... ' + $(if ($S.LabSim) { $S.LabSim.Text } elseif ($SansLabSim) { 'non demandé' } else { 'pas encore fait (série interrompue)' }))

    $rows = @()
    $atomicDir = Get-ChildItem $S.Local -Directory -Filter 'atomic-*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($atomicDir -and (Test-Path (Join-Path $atomicDir.FullName 'bilan.xml'))) { try { $rows = @(Import-Clixml (Join-Path $atomicDir.FullName 'bilan.xml')) } catch { } }
    $missed = @()
    $stoppedBefore = @()
    if ($rows.Count) {
        $ran = @($rows | Where-Object { $_.Level -ge 1 -or ($_.Level -eq 0 -and -not $_.PrereqFailed) })
        $seen = @($ran | Where-Object { $_.Level -ge 1 })
        $blocked = @($ran | Where-Object { $_.Level -ge 3 })
        $missed = @($rows | Where-Object { $_.Level -eq 0 -and -not $_.PrereqFailed })
        $stoppedBefore = @($rows | Where-Object { $_.PSObject.Properties['Cause'] -and $_.Cause })
        $pct = if ($ran.Count) { [int][Math]::Round(100.0 * $seen.Count / $ran.Count) } else { 0 }
        $r.Add(('  Atomic Red Team .... {0} tests ont vraiment tourné : {1} vus par Rempart ({2} %), dont {3} bloqués ou mis en pause ; {4} rien vu{5}' -f
                $ran.Count, $seen.Count, $pct, $blocked.Count, $missed.Count, $(if (-not $S.AtomicDone) { ' (SÉRIE INTERROMPUE)' } else { '' })))
        $r.Add('')
        $r.Add('ATOMIC RED TEAM, PAR TECHNIQUE')
        $r.Add(('  {0,-10} {1,-40} {2,5} {3,8} {4,6} {5,7} {6,10} {7,9} {8,11}' -f 'Technique', 'Ce qu''elle imite', 'Tests', 'Bloqués', 'Pause', 'Alerte', 'Surveillé', 'Rien vu', 'Pas tourné'))
        foreach ($tech in $techList) {
            $tr = @($rows | Where-Object { $_.Tag -like "$tech-*" })
            $label = if ($Catalog.Contains($tech)) { $Catalog[$tech] } else { '' }
            if ($tr.Count -eq 0) {
                $r.Add(('  {0,-10} {1,-40} {2}' -f $tech, $label, '(aucun test : technique absente ou pas encore atteinte)'))
                continue
            }
            $n = { param($cond) @($tr | Where-Object $cond).Count }
            $r.Add(('  {0,-10} {1,-40} {2,5} {3,8} {4,6} {5,7} {6,10} {7,9} {8,11}' -f $tech, $label, $tr.Count,
                    (& $n { $_.Level -eq 4 }), (& $n { $_.Level -eq 3 }), (& $n { $_.Level -eq 2 }), (& $n { $_.Level -eq 1 }),
                    (& $n { $_.Level -eq 0 -and -not $_.PrereqFailed }), (& $n { ($_.Level -eq 0 -and $_.PrereqFailed) -or $_.Level -lt 0 })))
        }
        $r.Add('')
        $r.Add('  Surveillé : action courante (simple téléchargement, outil d''administration) notée et suivie, sans gêner l''utilisateur.')
        $r.Add('  Pas tourné : prérequis impossibles, test manuel, test passé par le lanceur, programme de test en échec, ou test arrêté par Defender/Windows avant Rempart : rien à conclure.')
    }
    # Rejeu : AVANT -> APRÈS pour chaque test, et score total de la série d'origine mis à jour.
    if ($S.Rejeu) {
        if (-not $rows.Count) { $r.Add('  Atomic Red Team .... aucun test terminé (rejeu interrompu avant le premier test : voir journal.txt)') }
        $baseRows = @(Get-SeriesRows $S.Rejeu.Source)
        $byTag = @{}
        foreach ($x in $rows) { $byTag[$x.Tag] = $x }
        $combined = @(foreach ($b in $baseRows) { if ($byTag.ContainsKey($b.Tag)) { $byTag[$b.Tag] } else { $b } })
        try { $combined | Export-Clixml (Join-Path $S.Local 'bilan-combine.xml') -Encoding UTF8 } catch { }
        $old = Get-Score $baseRows
        $new = Get-Score $combined
        $r.Add('')
        $r.Add('AVANT -> APRÈS (chaque test rejoué)')
        foreach ($tag in @($S.Tests -split ',')) {
            $b = $baseRows | Where-Object { $_.Tag -eq $tag } | Select-Object -First 1
            $a = if ($byTag.ContainsKey($tag)) { $byTag[$tag] } else { $null }
            $r.Add(('  {0,-13} {1,-44} {2,-26} -> {3}' -f $tag, $(if ($b) { ([string]$b.Name).PadRight(44).Substring(0, 44) } else { '' }),
                    $(if ($b) { $b.Rempart } else { '?' }), $(if ($a) { "$($a.Rempart)$(if ($a.Cause -and $a.Rempart -notmatch 'arrêté par') { " (arrêté par $($a.Cause))" })" } else { 'pas encore rejoué (rejeu interrompu)' })))
        }
        $r.Add('')
        $r.Add(('SCORE TOTAL DE LA SÉRIE ({0} tests, rejeux compris) : {1}/{2} tests vus par Rempart avant ce rejeu -> {3}/{4} après' -f $new.Total,
                $old.Seen, $old.Ran, $new.Seen, $new.Ran))
        $r.Add("  (bilan de départ : $(Split-Path $S.Rejeu.Source -Leaf) ; les tests « pas tourné » ne comptent ni pour ni contre Rempart)")
        $left = @($combined | Where-Object { Test-ToReplay $_ })
        if ($left.Count) { $r.Add("  Encore à refaire ($($left.Count)) : $(($left | ForEach-Object { $_.Tag }) -join ', ') -> relance $ReplayCmd (il ne refera que ceux-là).") }
        else { $r.Add('  Plus aucun test à refaire.') }
    }
    elseif ($rows.Count) { }   # bilan Atomic déjà écrit plus haut
    elseif ($SansAtomic) { $r.Add('  Atomic Red Team .... non demandé') }
    elseif (-not (Test-Path (Join-Path $AtomicRoot 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'))) { $r.Add('  Atomic Red Team .... non testé (Atomic introuvable dans la VM)') }
    else { $r.Add('  Atomic Red Team .... aucun test terminé (série interrompue avant le premier)') }

    if ($missed.Count -or $stoppedBefore.Count -or ($S.LabSim -and @($S.LabSim.Failed).Count) -or ($S.Fire -and $S.Fire.Ko)) {
        $r.Add('')
        $r.Add('À ANALYSER EN PRIORITÉ')
        if ($S.Fire -and $S.Fire.Ko) { $r.Add("  - Pare-feu : $($S.Fire.Ko) vérification(s) en échec (voir parefeu.txt)") }
        if ($S.LabSim) { foreach ($l in @($S.LabSim.Failed)) { if ($l) { $r.Add("  - Banc d'essai : $($l -replace '\s+', ' ')") } } }
        foreach ($m in $missed) { $r.Add("  - $($m.Tag) : $($m.Name) (le test a tourné, Rempart n'a rien signalé)") }
        foreach ($m in $stoppedBefore) { $r.Add("  - $($m.Tag) : $($m.Name) (arrêté par $($m.Cause) AVANT Rempart : le test n'a pas tourné, à rejouer)") }
        $r.Add("  -> $ReplayCmd ne relance que les tests à refaire (quelques minutes au lieu de toute la série).")
    }
    if (@($S.Warnings).Count) {
        $r.Add('')
        $r.Add('AVERTISSEMENTS')
        foreach ($w in @($S.Warnings)) { $r.Add("  - $w") }
    }
    $r.Add('')
    $r.Add('DÉTAILS')
    if ($S.Fire -and -not $S.Rejeu) { $r.Add('  Pare-feu      : parefeu.txt') }
    if ($S.LabSim -and $S.LabSim.Report) { $r.Add("  Banc d'essai  : $($S.LabSim.Report)") }
    if ($atomicDir) { $r.Add("  Atomic        : $($atomicDir.Name)\RAPPORT.txt (chaque test en détail, journaux de Rempart)") }
    $r.Add('  Déroulement   : journal.txt (et journal-garde.txt pour les relances automatiques)')
    $r | Set-Content -Path (Join-Path $S.Local 'RAPPORT-GLOBAL.txt') -Encoding UTF8
    Save-State
    Set-ResumeTask $false
    try { [RempartLab.Proc]::KeepAwake($false) } catch { }
    try { Stop-Transcript | Out-Null } catch { }
    Sync-Shared

    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor Green
    Write-Host (' TERMINÉ le {0:dd/MM à HH:mm}. Bilan : {1}' -f (Get-Date), (Join-Path $(if ($S.Shared) { $S.Shared } else { $S.Local }) 'RAPPORT-GLOBAL.txt')) -ForegroundColor Green
    Write-Host ' Tu peux dire à Claude : « C''est fini ».' -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor Green
    $r | Select-Object -First 40 | ForEach-Object { Write-Host $_ }
    if (-not $SansElevation) { Read-Host 'Appuie sur Entrée pour fermer' | Out-Null }
  }
}
