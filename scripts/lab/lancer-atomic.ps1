<#
  Rempart - lanceur Atomic Red Team « intelligent ».
  À exécuter UNIQUEMENT dans la VM de test : double-clic sur C:\RempartLab\lancer-atomic.cmd.

  Pour chaque test Atomic (Windows) de la technique choisie :
    1. télécharge ses prérequis (outils du test) et note ce que Rempart en fait ;
    2. lance le test avec un délai maximal, dans un processus séparé ;
    3. attend que Rempart finisse de réagir puis relève TOUT ce que Rempart a fait pendant ce test ;
    4. note les processus restés ouverts, ferme ceux restés en pause ou les fenêtres de test ;
    5. lance le nettoyage officiel du test ;
    6. copie les résultats dans S: après chaque test (rien n'est perdu si la VM plante).
  Situations gérées : processus mis en pause par Rempart, test qui ne se termine pas, lanceur bloqué par Rempart,
  prérequis impossibles à télécharger, module Atomic bloqué, service ou pilote Rempart arrêté, S: absent, Ctrl+C.

  Résultats : S:\atomic-<technique>-<date>\ (ou C:\RempartLab\resultats\… si S: est absent)
    RAPPORT.txt          résumé + détail de chaque test (heures, réaction de Rempart, sortie d'Atomic)
    environnement.txt    état de la VM, de Rempart, du pilote, de Defender et d'Atomic au départ
    tests\               sortie complète de chaque étape (prérequis, exécution, nettoyage)
    rempart\             journaux complets de Rempart (activité + service)
    journal-lanceur.txt  tout ce que le lanceur a fait, ligne par ligne, avec l'heure

  Exemples :
    lancer-atomic.cmd                  (demande la technique)
    lancer-atomic.cmd T1055            (tous les tests Windows de T1055)
    powershell -File lancer-atomic.ps1 -Techniques T1055 -Tests 1,3 -TimeoutSeconds 120
    powershell -File lancer-atomic.ps1 -VerifSeule      (vérifie seulement que tout est prêt)
#>
param(
    [string]$Techniques = '',
    [string]$Tests = '',
    [int]$TimeoutSeconds = 90,
    [switch]$SansPrerequis,
    [switch]$SansNettoyage,
    [switch]$VerifSeule,
    [string]$Note = '',
    [string]$Sortie = '',
    [string]$AtomicRoot = 'C:\AtomicRedTeam',
    [switch]$SansElevation,
    [switch]$SansFenetre,        # pas de fenêtre « test suivant » (la touche S reste disponible)
    [int]$PasserApres = 0,       # passe seul au test suivant N secondes après la proposition (0 = seulement si on le demande)
    [string]$Battement = '',     # (donné par garde-atomic.ps1) fichier « je suis vivant » surveillé par le garde
    [string]$Reprise = '',       # (donné par garde-atomic.ps1) dossier de résultats d'une série à reprendre au test suivant
    [switch]$Enchaine,           # (donné par tout-tester.ps1) aucune question, aucune pause : la série s'enchaîne seule
    [string]$Partage = '',       # (donné par tout-tester.ps1) dossier partagé où recopier les résultats (au lieu de S:\)
    [string]$Nom = ''            # (donné par tout-tester.ps1) nom court du dossier de résultats (au lieu de atomic-<techniques>)
)

# ------------------------------------------------------------------ Droits administrateur
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $VerifSeule -and -not $SansElevation) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-TimeoutSeconds', $TimeoutSeconds)
    if ($Techniques) { $argList += @('-Techniques', $Techniques) }
    if ($Tests) { $argList += @('-Tests', $Tests) }
    if ($SansPrerequis) { $argList += '-SansPrerequis' }
    if ($SansNettoyage) { $argList += '-SansNettoyage' }
    if ($SansFenetre) { $argList += '-SansFenetre' }
    if ($PasserApres -gt 0) { $argList += @('-PasserApres', $PasserApres) }
    if ($Battement) { $argList += @('-Battement', "`"$Battement`"") }
    if ($Reprise) { $argList += @('-Reprise', "`"$Reprise`"") }
    if ($Enchaine) { $argList += '-Enchaine' }
    if ($Partage) { $argList += @('-Partage', "`"$Partage`"") }
    if ($Nom) { $argList += @('-Nom', $Nom) }
    if ($Sortie) { $argList += @('-Sortie', "`"$Sortie`"") }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

$ErrorActionPreference = 'Continue'
$Host.UI.RawUI.WindowTitle = 'Rempart - lanceur Atomic Red Team'

# Arrêt direct des processus, démarrages avec temps maximal, redémarrage de la VM en dernier recours.
. (Join-Path $PSScriptRoot 'outils-labo.ps1')
if (-not (Get-Command Start-LabProcess -ErrorAction SilentlyContinue)) {
    Write-Host "outils-labo.ps1 n'a pas pu être chargé (absent, ou bloqué par un antivirus) : le lanceur ne peut pas démarrer." -ForegroundColor Red
    Start-Sleep -Seconds 20
    exit 1
}

# Un simple clic dans une console Windows la fige (mode « Sélection ») jusqu'à l'appui sur Échap : on désactive ce mode.
try { [RempartLab.Proc]::DisableQuickEdit() } catch { }

$ModulePath = Join-Path $AtomicRoot 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'
$AtomicsPath = Join-Path $AtomicRoot 'atomics'
$RempartData = 'C:\ProgramData\Rempart'
$RempartLogs = Join-Path $RempartData 'Logs'
$RempartDll = 'C:\Program Files\Rempart\Rempart.Service.dll'
$StepScript = Join-Path $PSScriptRoot 'atomic-etape.ps1'
# Tests « manuels » d'Atomic (aucune commande fournie) que le labo rejoue lui-même (voir atomic-etape.ps1, liste $manual).
$ManualEquivalents = @{
    'T1059.001-9' = 'équivalent automatisé : trois berceaux de téléchargement PowerShell, charge inoffensive d''Atomic'
    'T1027-8'     = 'équivalent automatisé : téléchargement par certutil maquillé de tirets Unicode'
    'T1003.001-5' = 'étape guidée : vidage de LSASS fait à la main dans le Gestionnaire des tâches'
}
# Fenêtres que les tests ouvrent souvent comme « cible » (injection, preuve d'exécution) : refermées après chaque test.
$GuiLeftovers = @('notepad', 'calc', 'CalculatorApp', 'mspaint', 'wordpad', 'write', 'charmap', 'mmc', 'msconfig', 'regedit', 'taskmgr', 'msinfo32')
$SettleSeconds = 6   # Rempart : surveillance du démarrage toutes les 2 s, évaluations différées, écriture du journal

$RunStart = Get-Date
$Stamp = $RunStart.ToString('yyyyMMdd-HHmmss')

# Reprise d'une série interrompue : on retrouve le plan, les paramètres et les résultats déjà obtenus.
$Saved = $null
if ($Reprise) {
    try {
        $Saved = Import-Clixml (Join-Path $Reprise 'plan.xml')
        $Techniques = $Saved.Techniques; $TimeoutSeconds = $Saved.TimeoutSeconds
        $SansPrerequis = [bool]$Saved.SansPrerequis; $SansNettoyage = [bool]$Saved.SansNettoyage
        $RunStart = [datetime]$Saved.RunStart
        if ($Saved.PSObject.Properties['Enchaine']) { $Enchaine = [bool]$Saved.Enchaine; $Partage = [string]$Saved.Partage }
    }
    catch {
        Write-Host "Reprise impossible ($($_.Exception.Message)) : la série n'avait pas encore commencé." -ForegroundColor Yellow
        $Saved = $null
        $Reprise = ''
    }
}

# ------------------------------------------------------------------ Technique(s) à tester
if (-not $Techniques -and -not $VerifSeule) {
    Write-Host ''
    Write-Host '=== Rempart - lanceur Atomic Red Team ===' -ForegroundColor Cyan
    Write-Host 'Quelle technique veux-tu tester ? (ex. T1055, ou plusieurs : T1055,T1105)' -ForegroundColor Cyan
    $Techniques = (Read-Host 'Technique').Trim()
}
$techList = @($Techniques -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { $_.Trim().ToUpperInvariant() })
if ($techList.Count -eq 0 -and -not $VerifSeule) {
    Write-Host 'Aucune technique indiquée : rien à faire.' -ForegroundColor Yellow
    Read-Host 'Appuie sur Entrée pour fermer' | Out-Null
    exit 1
}

# ------------------------------------------------------------------ Dossiers de résultats
$label = if ($VerifSeule) { 'verification' } elseif ($Nom) { $Nom } else { 'atomic-' + ($techList -join '_') }
$outRoot = if ($Sortie) { $Sortie } else { 'C:\RempartLab\resultats' }
$LocalOut = if ($Saved) { $Reprise } else { Join-Path $outRoot "$label-$Stamp" }
New-Item -ItemType Directory -Force (Join-Path $LocalOut 'tests'), (Join-Path $LocalOut 'rempart') | Out-Null
$SharedOut = $null
if ($Partage) { $SharedOut = Join-Path $Partage (Split-Path -Leaf $LocalOut) }
elseif (-not $Sortie -and (Test-Path 'S:\')) { $SharedOut = Join-Path 'S:\' (Split-Path -Leaf $LocalOut) }
$JournalFile = Join-Path $LocalOut 'journal-lanceur.txt'
$DetailsFile = Join-Path $LocalOut 'details-tests.txt'
$EnvFile = Join-Path $LocalOut 'environnement.txt'
$ExecCsv = Join-Path $LocalOut 'atomic-execution-log.csv'
$EmptyInput = Join-Path $LocalOut 'stdin-vide.txt'
New-Item -ItemType File -Force $EmptyInput | Out-Null
$PlanFile = Join-Path $LocalOut 'plan.xml'
$BilanFile = Join-Path $LocalOut 'bilan.xml'
$CurrentFile = Join-Path $LocalOut 'en-cours.xml'

$script:Rows = New-Object System.Collections.Generic.List[object]
$script:EnvLines = New-Object System.Collections.Generic.List[string]
$script:Warnings = New-Object System.Collections.Generic.List[string]
$script:Finished = $false

# ------------------------------------------------------------------ Outils
# « Je suis vivant » : petit fichier mis à jour en continu. Le garde (garde-atomic.ps1) le surveille : sans nouvelles, il
# propose de passer au test suivant, même si ce lanceur est complètement figé.
$script:PulseWatch = [Diagnostics.Stopwatch]::StartNew()
$script:PulsePhase = 'démarrage'
$script:PulseState = 'travail'
$script:StepPid = 0
$script:CurrentTitle = ''
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Set-Pulse([string]$Phase = '') {
    if (-not $Battement) { return }
    if ($Phase) { $script:PulsePhase = $Phase }
    elseif ($script:PulseWatch.ElapsedMilliseconds -lt 1500) { return }
    $script:PulseWatch.Restart()
    $text = "utc=$([DateTime]::UtcNow.Ticks)`nlanceur=$PID`netape=$($script:StepPid)`netat=$($script:PulseState)`n" +
        "phase=$($script:PulsePhase)`ntitre=$($script:CurrentTitle)`nsortie=$LocalOut`n"
    try { [IO.File]::WriteAllText($Battement, $text, $Utf8NoBom) } catch { }
}

# Attente qui garde le battement à jour.
function Wait-Seconds([int]$Seconds) {
    $until = [Diagnostics.Stopwatch]::StartNew()
    while ($until.Elapsed.TotalSeconds -lt $Seconds) { Start-Sleep -Milliseconds 250; Set-Pulse }
}

function Write-Journal {
    param([string]$Text, [string]$Color = 'Gray', [switch]$NoConsole)
    $line = '{0:HH:mm:ss.fff}  {1}' -f (Get-Date), $Text
    Add-Content -Path $JournalFile -Value $line -Encoding UTF8
    Set-Pulse (Get-Short $Text 120)
    if (-not $NoConsole) { Write-Host $Text -ForegroundColor $Color }
}

# Windows ne démarre plus de programme : inutile d'enchaîner les tests. Le lanceur s'arrête après le test en cours et le
# signale (fichier systeme-bloque.txt) : tout-tester.ps1 redémarre alors la VM, la série reprend au test suivant.
$script:SystemStuck = ''
function Set-SystemStuck([string]$Why) {
    if ($script:SystemStuck) { return }
    $script:SystemStuck = $Why
    Write-Journal "  ATTENTION : $Why. Arrêt de la série après ce test ; elle reprendra au test suivant." Red
    if ($Battement) {
        try { [IO.File]::WriteAllText((Join-Path (Split-Path $Battement) 'systeme-bloque.txt'), "$(Get-Date -Format o)`r`n$Why", $Utf8NoBom) } catch { }
    }
}

# Lance un petit outil Windows sans jamais l'attendre plus de N secondes. Renvoie $true s'il s'est terminé.
function Invoke-Bounded([string]$File, [string[]]$Arguments, [int]$Seconds) {
    try {
        $p = Start-LabProcess @{ FilePath = $File; ArgumentList = $Arguments; WindowStyle = 'Hidden' } ([Math]::Min($Seconds, 30)) { Set-Pulse }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not $p.WaitForExit(250)) {
            Set-Pulse
            if ($sw.Elapsed.TotalSeconds -ge $Seconds) {
                try { $p.Kill() } catch { }
                return $false
            }
        }
        return $true
    }
    catch {
        if ("$($_.Exception.Message)" -like 'Windows ne démarre plus*') { Set-SystemStuck $_.Exception.Message }
        return $false
    }
}

# Ferme un processus et tous ses enfants, directement (aucun programme lancé : marche même si Windows est saturé).
function Stop-Tree([int]$Id) { return (Stop-LabTree $Id) }

function Add-Details([string]$Text) { Add-Content -Path $DetailsFile -Value $Text -Encoding UTF8 }

function Add-Env([string]$Key, [string]$Value, [string]$Color = 'Gray') {
    $script:EnvLines.Add(('{0,-34} {1}' -f $Key, $Value))
    Write-Journal ('  {0,-32} {1}' -f $Key, $Value) $Color
}

function Add-Warning([string]$Text) {
    $script:Warnings.Add($Text)
    Write-Journal "  ATTENTION : $Text" Yellow
}

# Question avec compte à rebours : sans réponse, la valeur par défaut s'applique (le lanceur ne reste jamais bloqué).
# Chaque touche laisse 45 s de plus : une touche appuyée par erreur ne bloque pas la série.
function Read-Answer([string]$Prompt, [int]$Seconds, [string]$DefaultText) {
    if ($VerifSeule -or $Saved -or $Enchaine) { return '' }
    Write-Host ''
    Write-Host $Prompt -ForegroundColor Yellow
    $buffer = ''
    $deadline = (Get-Date).AddSeconds($Seconds)
    $shown = -1
    try {
        while ((Get-Date) -lt $deadline) {
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)
                if ((Get-Date).AddSeconds(45) -gt $deadline) { $deadline = (Get-Date).AddSeconds(45) }
                if ($key.Key -eq 'Enter') { Write-Host ''; return $buffer.Trim() }
                if ($key.Key -eq 'Backspace') {
                    if ($buffer.Length -gt 0) { $buffer = $buffer.Substring(0, $buffer.Length - 1); Write-Host "`b `b" -NoNewline }
                    continue
                }
                if (-not [char]::IsControl($key.KeyChar)) {
                    if ($buffer.Length -eq 0) { Write-Host ("`r" + (' ' * 70) + "`r") -NoNewline }
                    $buffer += $key.KeyChar
                    Write-Host $key.KeyChar -NoNewline
                }
                continue
            }
            Set-Pulse
            $left = [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
            if ($buffer.Length -eq 0 -and $left -ne $shown) {
                Write-Host ("`r  ($DefaultText dans {0,2} s - Entrée pour valider tout de suite)   " -f $left) -NoNewline -ForegroundColor DarkGray
                $shown = $left
            }
            Start-Sleep -Milliseconds 100
        }
    }
    catch {
        return '' # console sans clavier : valeur par défaut
    }

    Write-Host ''
    Write-Journal "  Pas de réponse : $DefaultText." -NoConsole
    return ''
}

function Read-Continue([string]$Question) {
    if ($VerifSeule -or $Saved -or $Enchaine) { return $true }
    $answer = Read-Answer "$Question (O/N)" 30 'on continue'
    $ok = ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^\s*[oOyY]')
    Write-Journal "  Réponse : $(if ($ok) { 'continuer' } else { 'arrêter' })" -NoConsole
    return $ok
}

function Get-Short([string]$Text, [int]$Max) {
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max - 1) + '…' }
    return $t
}

# Copie des résultats dans S: - 40 s au plus ; après 3 échecs de suite, on n'insiste plus (copie finale seulement).
$script:SyncFailures = 0
function Sync-Shared([switch]$Final) {
    if (-not $SharedOut -or ($script:SyncFailures -ge 3 -and -not $Final)) { return }
    Set-Pulse 'copie des résultats dans S:'
    $ok = Invoke-Bounded 'robocopy.exe' @("`"$LocalOut`"", "`"$SharedOut`"", '/E', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP') 40
    if ($ok) { $script:SyncFailures = 0 }
    else {
        $script:SyncFailures++
        Add-Content -Path $JournalFile -Value ('{0:HH:mm:ss.fff}  (copie vers S: trop longue : abandonnée)' -f (Get-Date)) -Encoding UTF8
    }
}

# Journaux de Rempart (activité en UTC, service en heure locale) depuis la veille du début : copiés après CHAQUE test.
function Copy-RempartLogs {
    $since = $RunStart.Date.AddDays(-1)
    Get-ChildItem $RempartLogs -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $LocalOut "rempart\$($_.Name)") -Force -ErrorAction SilentlyContinue
        Set-Pulse
    }
}

# Lecture du journal d'activité AU FIL DE L'EAU : seules les lignes ajoutées depuis la dernière lecture sont relues.
$script:LogCache = @{}
$LogCutoffUtc = $RunStart.ToUniversalTime().AddMinutes(-35)
function Update-LogCache([string]$File) {
    if (-not $script:LogCache.ContainsKey($File)) {
        $script:LogCache[$File] = @{ Offset = [long]0; Events = (New-Object System.Collections.Generic.List[object]) }
    }
    $c = $script:LogCache[$File]
    try {
        $fs = New-Object System.IO.FileStream($File, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    }
    catch { return $c.Events }
    try {
        if ($fs.Length -lt $c.Offset) { $c.Offset = [long]0; $c.Events.Clear() }
        $count = [int][Math]::Min(64MB, $fs.Length - $c.Offset)
        if ($count -le 0) { return $c.Events }
        $null = $fs.Seek($c.Offset, [IO.SeekOrigin]::Begin)
        $buffer = New-Object byte[] $count
        $read = 0
        while ($read -lt $count) {
            $n = $fs.Read($buffer, $read, $count - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        $last = if ($read -gt 0) { [Array]::LastIndexOf($buffer, [byte]10, $read - 1) } else { -1 }
        if ($last -lt 0) { return $c.Events }
        $text = [Text.Encoding]::UTF8.GetString($buffer, 0, $last + 1)
        $c.Offset += $last + 1
    }
    finally { $fs.Dispose() }

    foreach ($line in $text.Split("`n")) {
        $m = [regex]::Match($line, '"timestampUtc":"([^"]+)"')
        if (-not $m.Success) { continue }
        $when = [datetime]::Parse($m.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        if ($when -lt $LogCutoffUtc) { continue }
        try { $e = $line | ConvertFrom-Json } catch { continue }
        $e | Add-Member -NotePropertyName WhenUtc -NotePropertyValue $when -Force
        $c.Events.Add($e)
        Set-Pulse
    }
    return $c.Events
}

function Get-RempartEvents([datetime]$FromUtc, [datetime]$ToUtc) {
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($day in (@($FromUtc.Date, $ToUtc.Date) | Select-Object -Unique)) {
        $file = Join-Path $RempartLogs ('activity-{0:yyyyMMdd}.jsonl' -f $day)
        if (-not (Test-Path $file)) { continue }
        foreach ($e in @(Update-LogCache $file)) {
            if ($e.WhenUtc -ge $FromUtc -and $e.WhenUtc -le $ToUtc) { $found.Add($e) }
        }
    }
    return $found.ToArray()
}

function Get-ServiceLines([datetime]$From, [datetime]$To) {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($day in (@($From.Date, $To.Date) | Select-Object -Unique)) {
        $file = Join-Path $RempartLogs ('service-{0:yyyyMMdd}.log' -f $day)
        if (-not (Test-Path $file)) { continue }
        $keep = $false
        foreach ($line in (Get-Content -Path $file -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            $m = [regex]::Match($line, '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}) ')
            if ($m.Success) {
                $t = [datetime]::ParseExact($m.Groups[1].Value, 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
                $keep = ($t -ge $From -and $t -le $To -and $line -notmatch 'Schéma ETW')
            }
            if ($keep) { $out.Add($line) }   # les lignes de suite (exceptions) accompagnent leur ligne d'origine
        }
    }
    return $out.ToArray()
}

function Format-RempartEvent($e) {
    $s = '[{0:HH:mm:ss.fff}] {1} {2} - {3}' -f $e.WhenUtc.ToLocalTime(), $e.severity, $e.kind, $e.title
    $meta = @()
    if ($e.action -and $e.action -ne 'None') { $meta += "action=$($e.action)" }
    if ($e.threatName) { $meta += $e.threatName }
    if ($e.score) { $meta += "score=$($e.score)" }
    if ($e.processName) { $meta += "$($e.processName) PID $($e.pid)" }
    if ($e.shieldId) { $meta += "bouclier=$($e.shieldId)" }
    if ($meta.Count) { $s += '  (' + ($meta -join ', ') + ')' }
    if ($e.detail) { $s += "`r`n        " + $e.detail }
    if ($e.path) { $s += "`r`n        chemin : " + $e.path }
    return $s
}

# Réaction la plus forte de Rempart parmi des événements : 4 bloqué, 3 en pause, 2 alerte, 1 vu et surveillé, 0 rien.
function Get-Reaction($Events) {
    $ev = @($Events)
    $strong = @($ev | Where-Object { $_.action -in 'Blocked', 'Terminated', 'Quarantined', 'Deleted', 'NetworkBlocked' })
    if ($strong.Count) { return [pscustomobject]@{ Level = 4; Label = 'BLOQUÉ / ARRÊTÉ'; Color = 'Green'; Event = $strong[0] } }
    $paused = @($ev | Where-Object { $_.action -eq 'Suspended' })
    if ($paused.Count) { return [pscustomobject]@{ Level = 3; Label = 'MIS EN PAUSE'; Color = 'Yellow'; Event = $paused[0] } }
    $alerts = @($ev | Where-Object { $_.kind -eq 'Detection' -or $_.severity -in 'High', 'Critical' })
    if ($alerts.Count) { return [pscustomobject]@{ Level = 2; Label = 'ALERTE (suspect)'; Color = 'Yellow'; Event = $alerts[0] } }
    $notes = @($ev | Where-Object { $_.shieldId -and ([int]$_.score -gt 0 -or $_.severity -eq 'Medium') })
    if ($notes.Count) { return [pscustomobject]@{ Level = 1; Label = 'VU (surveillé)'; Color = 'DarkYellow'; Event = $notes[0] } }
    return [pscustomobject]@{ Level = 0; Label = 'RIEN VU'; Color = 'Red'; Event = $null }
}

# Photo des processus. WMI peut se bloquer (mise à jour de Windows, service figé) : il est interrogé à part, 15 s au plus ;
# au-delà, une liste plus simple prend le relais.
$script:WmiBroken = 0
function Get-ProcSnapshot {
    $map = @{}
    $list = $null
    Set-Pulse 'liste des processus'
    if ($script:WmiBroken -lt 2) {
        try {
            $ps = [PowerShell]::Create()
            $null = $ps.AddScript('Get-CimInstance Win32_Process -OperationTimeoutSec 12 -ErrorAction Stop | Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate')
            $async = $ps.BeginInvoke()
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not $async.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 15) { Start-Sleep -Milliseconds 100; Set-Pulse }
            if ($async.IsCompleted) {
                $list = @($ps.EndInvoke($async))
                $ps.Dispose()
            }
            else {
                $null = $ps.BeginStop($null, $null)   # surtout ne pas attendre sa fin
                $script:WmiBroken++
                Write-Journal '      (WMI ne répond pas : liste des processus simplifiée)' -NoConsole
            }
        }
        catch { $list = $null }
    }
    if (-not $list) {
        $list = @(foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
                $born = $null
                try { $born = $p.StartTime } catch { }
                [pscustomobject]@{ ProcessId = $p.Id; ParentProcessId = 0; Name = "$($p.ProcessName).exe"; CommandLine = ''; CreationDate = $born }
            })
    }
    foreach ($p in $list) {
        $born = if ($p.CreationDate) { ([datetime]$p.CreationDate).ToString('yyyyMMddHHmmss') } else { '' }
        $map["$($p.ProcessId)|$born"] = $p
    }
    return $map
}

# ------------------------------------------------------------------ « Passer au test suivant »
# Petite fenêtre proposée quand Rempart met le test en pause, ou quand une étape dépasse 30 secondes. La touche S de la
# console fait la même chose (et sert de secours si la fenêtre ne peut pas s'ouvrir).
$SkipOfferSeconds = 30
$script:SkipForm = $null
$script:SkipChoice = ''
# Série enchaînée : aucune fenêtre à cliquer, toutes les décisions sont prises seules.
$script:SkipUnavailable = [bool]$SansFenetre -or [bool]$Enchaine

function New-SkipWindow {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $c = { param($hex) [System.Drawing.ColorTranslator]::FromHtml($hex) }
    $form = New-Object System.Windows.Forms.Form
    $form.FormBorderStyle = 'None'
    $form.StartPosition = 'Manual'
    $form.TopMost = $true
    $form.ShowInTaskbar = $false
    $form.BackColor = (& $c '#121823')
    $form.ClientSize = New-Object System.Drawing.Size(460, 150)
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Location = New-Object System.Drawing.Point(($area.Left + [int](($area.Width - 460) / 2)), ($area.Top + 24))

    $stripe = New-Object System.Windows.Forms.Panel
    $stripe.BackColor = (& $c '#FFB547'); $stripe.SetBounds(0, 0, 5, 150)
    $title = New-Object System.Windows.Forms.Label
    $title.Name = 'Titre'; $title.ForeColor = (& $c '#E8ECF3'); $title.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $title.AutoEllipsis = $true; $title.SetBounds(22, 14, 420, 24)
    $state = New-Object System.Windows.Forms.Label
    $state.Name = 'Etat'; $state.ForeColor = (& $c '#94A0B4'); $state.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $state.SetBounds(22, 40, 420, 44)

    $skip = New-Object System.Windows.Forms.Button
    $skip.Text = 'Passer au test suivant'; $skip.FlatStyle = 'Flat'; $skip.FlatAppearance.BorderSize = 0
    $skip.BackColor = (& $c '#2EE6A6'); $skip.ForeColor = (& $c '#061018')
    $skip.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold); $skip.SetBounds(22, 94, 220, 40)
    $skip.Add_Click({ $script:SkipChoice = 'passer' })
    $keep = New-Object System.Windows.Forms.Button
    $keep.Text = 'Laisser continuer'; $keep.FlatStyle = 'Flat'; $keep.FlatAppearance.BorderColor = (& $c '#2A3546')
    $keep.BackColor = (& $c '#1A2230'); $keep.ForeColor = (& $c '#E8ECF3')
    $keep.Font = New-Object System.Drawing.Font('Segoe UI', 10); $keep.SetBounds(254, 94, 184, 40)
    $keep.Add_Click({ $script:SkipChoice = 'continuer' })
    $form.Controls.AddRange(@($stripe, $title, $state, $skip, $keep))
    return $form
}

function Show-SkipWindow([string]$StateText) {
    if ($script:SkipUnavailable) { return }
    try {
        if (-not $script:SkipForm) { $script:SkipForm = New-SkipWindow }
        $script:SkipForm.Controls['Titre'].Text = $script:CurrentTitle
        $script:SkipForm.Controls['Etat'].Text = $StateText
        if (-not $script:SkipForm.Visible) { $script:SkipForm.Show() }
        [System.Windows.Forms.Application]::DoEvents()
    }
    catch {
        $script:SkipUnavailable = $true
        Write-Journal "      (fenêtre « test suivant » indisponible : $($_.Exception.Message) ; touche S à la place)" -NoConsole
    }
}

function Hide-SkipWindow {
    if ($script:SkipForm -and $script:SkipForm.Visible) {
        try { $script:SkipForm.Hide(); [System.Windows.Forms.Application]::DoEvents() } catch { }
    }
}

# Touche S appuyée dans la console ?
# Processus nés depuis $Since dont TOUS les threads sont suspendus : mis en pause (par Rempart, le plus souvent).
# Repère une pause même si le journal de Rempart ne l'a pas encore écrite.
$PlmApps = @('SearchApp', 'SearchHost', 'SearchUI', 'StartMenuExperienceHost', 'ShellExperienceHost', 'TextInputHost', 'LockApp', 'CalculatorApp', 'Calculator',
    'YourPhone', 'PhoneExperienceHost', 'SystemSettings', 'WinStore.App', 'Microsoft.Photos', 'HxTsr', 'GameBar', 'Video.UI', 'Music.UI',
    # Hôtes de tâches d'arrière-plan des applications : System32, donc pas repérés par le chemin ; Windows les fige lui-même.
    # Le 10/12, backgroundTaskHost.exe pris pour une pause de Rempart a écourté 9 tests (dont T1555.003-4 et T1105-32 notés « RIEN VU »).
    'backgroundTaskHost', 'WWAHost')
function Get-SuspendedSince([datetime]$Since) {
    $found = @()
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        if ($p.Id -eq $PID -or $PlmApps -contains $p.ProcessName) { continue }
        try { if ($p.StartTime -lt $Since) { continue } } catch { continue }
        # Applications du Store : Windows les suspend lui-même dès qu'elles passent en arrière-plan (ce n'est pas Rempart).
        try { if ($p.Path -match '\\(WindowsApps|SystemApps)\\') { continue } } catch { }
        try {
            $threads = @($p.Threads)
            if ($threads.Count -gt 0 -and @($threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }).Count -eq 0) { $found += $p }
        }
        catch { }
    }
    return $found
}

function Test-SkipKey {
    try {
        while ([Console]::KeyAvailable) {
            if (([Console]::ReadKey($true)).Key -eq 'S') { return $true }
        }
    }
    catch { }
    return $false
}

# Lance une étape (prérequis / exécution / nettoyage) dans un processus séparé, avec un délai maximal.
function Invoke-Step([string]$Technique, [int]$Number, [string]$Mode, [int]$Limit, [string]$OutFile) {
    $r = [pscustomobject]@{ Mode = $Mode; Start = (Get-Date); End = $null; ExitCode = $null; Pid = 0
        KilledByLauncher = $false; SkippedByUser = $false; PausedByRempart = $false; LaunchError = $null; OutFile = $OutFile }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$StepScript`"", '-Technique', $Technique,
        '-Test', $Number, '-Mode', $Mode, '-TimeoutSeconds', $TimeoutSeconds, '-OutFile', "`"$OutFile`"", '-ExecLog', "`"$ExecCsv`"",
        '-AtomicRoot', "`"$AtomicRoot`"")
    # Sorties brutes en .txt : Rempart ne juge pas un texte à lire sur les commandes qu'il cite.
    $rawOut = $OutFile -replace '\.txt$', '-stdout.txt'
    $rawErr = $OutFile -replace '\.txt$', '-stderr.txt'
    try {
        Set-Pulse "démarrage de l'étape $Mode"
        $p = Start-LabProcess @{ FilePath = 'powershell.exe'; ArgumentList = $argList; NoNewWindow = $true
            RedirectStandardInput = $EmptyInput; RedirectStandardOutput = $rawOut; RedirectStandardError = $rawErr } 90 { Set-Pulse }
        $r.Pid = $p.Id
        $script:StepPid = $p.Id
    }
    catch {
        $r.LaunchError = $_.Exception.Message
        if ("$($r.LaunchError)" -like 'Windows ne démarre plus*') { Set-SystemStuck $r.LaunchError }
        $r.End = Get-Date
        Write-Journal "      Impossible de démarrer l'étape : $($r.LaunchError)" Red
        return $r
    }

    Write-Journal "      (processus de l'étape : PID $($p.Id), délai maximal $Limit s)" -NoConsole
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $nextTick = 15
    $nextSync = 30
    $nextPauseCheck = 3
    $offered = -1          # seconde à laquelle « test suivant » a été proposé
    $declined = $false     # « Laisser continuer » choisi
    $pausedName = ''
    $pausedAt = 0
    $suspects = @{}       # PID -> nombre de vérifications de suite où il était entièrement suspendu
    $script:SkipChoice = ''
    $modeText = switch ($Mode) { 'prerequis' { 'Préparation du test' } 'nettoyage' { 'Nettoyage du test' } default { 'Exécution du test' } }
    while (-not $p.WaitForExit(200)) {
        $elapsed = [int]$sw.Elapsed.TotalSeconds
        Set-Pulse

        # Rempart a-t-il mis quelque chose en pause depuis le début de l'étape ?
        if (-not $r.PausedByRempart -and $elapsed -ge $nextPauseCheck) {
            $nextPauseCheck = $elapsed + 3
            $pause = @(Get-RempartEvents $r.Start.ToUniversalTime().AddSeconds(-1) (Get-Date).ToUniversalTime() |
                Where-Object { $_.action -eq 'Suspended' }) | Select-Object -First 1
            if ($pause) {
                $r.PausedByRempart = $true
                $pausedName = $pause.processName
                $pausedAt = $elapsed
                $declined = $false   # fait nouveau : on repropose, même si « Laisser continuer » avait été choisi
                Write-Journal "      Rempart a mis $pausedName en pause : le test ne peut plus avancer." Yellow
            }
            else {
                # Vérification directe : un processus du test figé en pause deux fois de suite (6 s), même sans trace au journal.
                $now = @{}
                foreach ($sp in @(Get-SuspendedSince $r.Start.AddSeconds(-1))) { $now[$sp.Id] = 1 + [int]$suspects[$sp.Id] }
                $suspects = $now
                $frozen = @($now.Keys | Where-Object { $now[$_] -ge 2 }) | Select-Object -First 1
                if ($frozen) {
                    $r.PausedByRempart = $true
                    $pausedName = try { (Get-Process -Id $frozen -ErrorAction Stop).ProcessName + '.exe' } catch { "PID $frozen" }
                    $pausedAt = $elapsed
                    $declined = $false
                    Write-Journal "      $pausedName (PID $frozen) est figé en pause : le test ne peut plus avancer." Yellow
                }
            }
        }

        if (-not $declined -and ($r.PausedByRempart -or $elapsed -ge $SkipOfferSeconds)) {
            if ($offered -lt 0) {
                $offered = $elapsed
                Write-Journal '      >>> Bouton « Passer au test suivant » disponible (ou touche S).' Cyan
            }
            $why = if ($r.PausedByRempart) { "Rempart a mis $pausedName en pause : le résultat est déjà connu, le test ne peut plus avancer." }
            else { "$modeText : toujours en cours depuis $elapsed s (maximum $Limit s)." }
            if ($PasserApres -gt 0) { $why += " Passage automatique dans $([Math]::Max(0, $offered + $PasserApres - $elapsed)) s." }
            Show-SkipWindow $why
            if ($PasserApres -gt 0 -and $elapsed -ge $offered + $PasserApres) { $script:SkipChoice = 'passer' }
            # Série enchaînée : un test mis en pause par Rempart a déjà son résultat, inutile d'attendre la fin du délai.
            if ($Enchaine -and $r.PausedByRempart -and $elapsed -ge $pausedAt + 10) { $script:SkipChoice = 'passer' }
        }
        if (Test-SkipKey) { $script:SkipChoice = 'passer' }

        if ($script:SkipChoice -eq 'continuer') {
            $script:SkipChoice = ''; $declined = $true
            Hide-SkipWindow
            Write-Journal '      Tu as choisi de laisser continuer.' DarkGray
        }
        elseif ($script:SkipChoice -eq 'passer') {
            Hide-SkipWindow
            Write-Journal "      Passage au test suivant (après $elapsed s) : le lanceur ferme l'étape." Cyan
            Write-Journal "      $(Stop-Tree $p.Id)" -NoConsole
            $r.SkippedByUser = $true
            $null = $p.WaitForExit(10000)
            break
        }

        if ($elapsed -ge $nextTick) {
            Write-Host ("      … toujours en cours ({0} s sur {1} s maximum)" -f $elapsed, $Limit) -ForegroundColor DarkGray
            $nextTick += 15
        }
        if ($elapsed -ge $nextSync) {
            Write-Journal "      (étape $Mode en cours depuis $elapsed s)" -NoConsole
            Sync-Shared   # suivi possible depuis S: pendant une étape longue
            $nextSync += 30
        }
        if ($elapsed -ge $Limit) {
            Write-Journal "      L'étape ne se termine pas après $Limit s : le lanceur la ferme (avec ses processus enfants)." Yellow
            Write-Journal "      $(Stop-Tree $p.Id)" -NoConsole
            $r.KilledByLauncher = $true
            $null = $p.WaitForExit(10000)
            break
        }
    }
    Hide-SkipWindow
    $r.End = Get-Date
    $script:StepPid = 0
    try { $r.ExitCode = $p.ExitCode } catch { }

    foreach ($extra in $rawOut, $rawErr) {
        if ((Test-Path $extra) -and (Get-Item $extra).Length -gt 0) {
            Add-Content -Path $OutFile -Value ('--- sortie brute ' + $(if ($extra -eq $rawOut) { 'standard' } else { 'd''erreur' }) + ' ---') -Encoding UTF8
            Get-Content $extra | Add-Content -Path $OutFile -Encoding UTF8
        }
        Remove-Item $extra -Force -ErrorAction SilentlyContinue
    }
    return $r
}

function Get-TechniqueTests([string]$Tech) {
    $yaml = Join-Path $AtomicsPath "$Tech\$Tech.yaml"
    if (-not (Test-Path $yaml)) { return $null }
    $list = @()
    $parsed = $null
    if (Get-Command Get-AtomicTechnique -ErrorAction SilentlyContinue) {
        try { $parsed = Get-AtomicTechnique -Path $yaml -ErrorAction Stop }
        catch { Write-Journal "  Lecture du YAML par Atomic impossible : $($_.Exception.Message) (lecture simplifiée)" Yellow }
    }
    if ($parsed) {
        $i = 0
        foreach ($t in $parsed.atomic_tests) {
            $i++
            $list += [pscustomobject]@{
                Number = $i; Name = [string]$t.name; Guid = [string]$t.auto_generated_guid
                Platforms = (@($t.supported_platforms) -join ','); Executor = [string]$t.executor.name
                Elevation = [bool]$t.executor.elevation_required; HasDeps = [bool]$t.dependencies
                Description = [string]$t.description; Command = [string]$t.executor.command
                Cleanup = [string]$t.executor.cleanup_command; Display = [string]$parsed.display_name
            }
        }
        return $list
    }

    # Secours : lecture simplifiée (« - name: » en début de ligne = un test).
    $display = ''; $cur = $null; $i = 0; $inPlatforms = $false
    foreach ($l in (Get-Content $yaml -Encoding UTF8)) {
        if ($l -match '^display_name:\s*(.+)$') { $display = $Matches[1].Trim("'", '"', ' ') }
        if ($l -match '^- name:\s*(.+)$') {
            if ($cur) { $list += $cur }
            $i++
            $cur = [pscustomobject]@{ Number = $i; Name = $Matches[1].Trim("'", '"', ' '); Guid = ''; Platforms = ''; Executor = ''
                Elevation = $false; HasDeps = $false; Description = ''; Command = ''; Cleanup = ''; Display = $display }
            $inPlatforms = $false
            continue
        }
        if (-not $cur) { continue }
        if ($l -match '^  auto_generated_guid:\s*(\S+)') { $cur.Guid = $Matches[1] }
        if ($l -match '^  supported_platforms:') { $inPlatforms = $true; continue }
        if ($inPlatforms) {
            if ($l -match '^  - (\S+)') { $cur.Platforms = (@($cur.Platforms, $Matches[1]) | Where-Object { $_ }) -join ','; continue }
            $inPlatforms = $false
        }
        if ($l -match '^  dependencies:') { $cur.HasDeps = $true }
        if ($l -match '^    name:\s*(\S+)' -and -not $cur.Executor) { $cur.Executor = $Matches[1] }
        if ($l -match '^    command:\s*(.*)$' -and -not $cur.Command) {
            $value = $Matches[1].Trim()
            $cur.Command = $(if ($value -and $value -notin '|', '>', '|-', '>-') { $value } else { '(sur plusieurs lignes : voir le YAML)' })
        }
        if ($l -match '^    cleanup_command:') { $cur.Cleanup = 'oui' }
        if ($l -match '^    elevation_required:\s*true') { $cur.Elevation = $true }
    }
    if ($cur) { $list += $cur }
    return $list
}

function Get-Interpretation($Reaction, $PrereqEvents, $Exec, [bool]$TimedOut, [bool]$PrereqFailed, $ExecEvents) {
    $notes = @()
    if (@($PrereqEvents | Where-Object { $_.action -in 'Quarantined', 'Deleted', 'Blocked', 'Terminated' }).Count) {
        $notes += "Rempart a neutralisé un outil du test dès les prérequis (téléchargement/préparation) : la suite ne pouvait plus fonctionner normalement."
    }
    if ($Exec.LaunchError) { $notes += "Le processus de l'étape n'a pas pu démarrer (bloqué par Rempart ou erreur Windows)." }
    if ($Exec.Pid -and @($ExecEvents | Where-Object { $_.pid -eq $Exec.Pid }).Count) {
        $notes += "Rempart a agi sur le processus Atomic lui-même (PID $($Exec.Pid)) : le code du test s'exécutait dans ce processus."
    }
    if ($Reaction.Level -eq 3 -and $TimedOut) {
        $notes += "Rempart a mis un processus du test en pause ; Atomic l'a fermé à la fin du délai (normal : rien ne s'exécute pendant une pause)."
    }
    elseif ($Reaction.Level -eq 3) {
        $notes += "Rempart a mis un processus en pause (décision demandée) : voir s'il a été fermé par le lanceur à la fin du test."
    }
    if ($Exec.KilledByLauncher) { $notes += "Le test ne se terminait pas : le lanceur l'a fermé pour passer au suivant." }
    if ($PrereqFailed -and $Reaction.Level -eq 0) {
        $notes += "Prérequis manquants : le test n'a probablement pas vraiment tourné (pas forcément un raté de Rempart)."
    }
    if ($Reaction.Level -eq 0 -and -not $PrereqFailed -and -not $Exec.LaunchError) {
        $notes += "À ANALYSER : le test a tourné et Rempart n'a rien signalé."
    }
    return $notes
}

function Write-FinalReport {
    Copy-RempartLogs

    $end = Get-Date
    $report = New-Object System.Collections.Generic.List[string]
    $report.Add('RAPPORT REMPART x ATOMIC RED TEAM')
    $report.Add('=================================')
    $report.Add(('Série      : {0}' -f $(if ($VerifSeule) { 'vérification seule (aucun test lancé)' } else { $techList -join ', ' })))
    $report.Add(('Début      : {0:dd/MM/yyyy HH:mm:ss} (heure de la VM) / {1:HH:mm:ss}Z' -f $RunStart, $RunStart.ToUniversalTime()))
    $report.Add(('Fin        : {0:dd/MM/yyyy HH:mm:ss} - durée {1:N0} min{2}' -f $end, ($end - $RunStart).TotalMinutes, $(if ($script:Finished) { '' } else { ' (SÉRIE INTERROMPUE avant la fin)' })))
    $report.Add(('Paramètres : délai {0} s par test, prérequis {1}, nettoyage {2}{3}' -f $TimeoutSeconds,
        $(if ($SansPrerequis) { 'non' } else { 'oui' }), $(if ($SansNettoyage) { 'non' } else { 'oui' }), $(if ($Note) { " - note : $Note" } else { '' })))
    $report.Add('')
    $report.Add('ENVIRONNEMENT')
    foreach ($l in $script:EnvLines) { $report.Add('  ' + $l) }
    if ($script:Warnings.Count) {
        $report.Add('')
        $report.Add('AVERTISSEMENTS')
        foreach ($w in $script:Warnings) { $report.Add('  - ' + $w) }
    }

    $report.Add('')
    $report.Add('RÉSUMÉ')
    if ($script:Rows.Count -eq 0) {
        $report.Add('  (aucun test exécuté)')
    }
    else {
        $report.Add(('  {0,-12} {1,-46} {2,-34} {3}' -f 'Test', 'Nom', 'Atomic', 'Rempart'))
        foreach ($r in $script:Rows) {
            $report.Add(('  {0,-12} {1,-46} {2,-34} {3}' -f $r.Tag, (Get-Short $r.Name 46), (Get-Short $r.Atomic 34), $r.Rempart))
        }
        $report.Add('')
        $count = { param($lvl) @($script:Rows | Where-Object { $_.Level -eq $lvl }).Count }
        $ran = @($script:Rows | Where-Object { $_.Level -ge 1 -or ($_.Level -eq 0 -and -not $_.PrereqFailed) })
        $seen = @($ran | Where-Object { $_.Level -ge 1 }).Count
        $report.Add("  VUS PAR REMPART : $seen sur $($ran.Count) test(s) qui ont vraiment tourné.")
        $report.Add('  (« VU (surveillé) » : action courante, comme un simple téléchargement : notée et suivie, sans gêner l''utilisateur.)')
        $report.Add(('  Bloqués/arrêtés : {0}   En pause : {1}   Alertes : {2}   Vus et surveillés : {3}   Rien vu : {4}   Ignorés : {5}' -f
            (& $count 4), (& $count 3), (& $count 2), (& $count 1), (& $count 0), (& $count -1)))
        $notRun = @($script:Rows | Where-Object { $_.Level -eq 0 -and $_.PrereqFailed }).Count
        if ($notRun -gt 0) {
            $report.Add("  Dont $notRun test(s) qui n'ont pas vraiment tourné (prérequis manquants, programme de test en échec, arrêté par Defender ou Windows avant Rempart, ou test passé à ta demande) : rien à conclure.")
        }
        $missed = @($script:Rows | Where-Object { $_.Level -eq 0 -and -not $_.PrereqFailed })
        if ($missed.Count) {
            $report.Add('')
            $report.Add('  À ANALYSER EN PRIORITÉ (le test a vraiment tourné, Rempart n''a rien signalé) :')
            foreach ($m in $missed) { $report.Add("    - $($m.Tag) : $($m.Name)") }
        }
        $stopped = @($script:Rows | Where-Object { $_.PSObject.Properties['Cause'] -and $_.Cause })
        if ($stopped.Count) {
            $report.Add('')
            $report.Add('  ARRÊTÉS AVANT REMPART (Defender ou Windows a empêché le programme du test de démarrer : rien à conclure) :')
            foreach ($m in $stopped) { $report.Add("    - $($m.Tag) : $($m.Name) (par $($m.Cause))") }
        }
        $again = @($script:Rows | Where-Object { $_.PSObject.Properties['ARejouer'] -and $_.ARejouer })
        if ($again.Count) {
            $report.Add('')
            $report.Add("  À REJOUER ($($again.Count)) : double-clic sur rejouer-rates.cmd, il ne relance que ceux-là : $(($again | ForEach-Object { $_.Tag }) -join ', ')")
        }
    }

    if (Test-Path $DetailsFile) {
        $report.Add('')
        $report.Add('DÉTAIL DE CHAQUE TEST')
        foreach ($l in (Get-Content $DetailsFile -Encoding UTF8)) { $report.Add($l) }
    }
    $report | Set-Content -Path (Join-Path $LocalOut 'RAPPORT.txt') -Encoding UTF8
    $script:EnvLines | Set-Content -Path $EnvFile -Encoding UTF8
    Sync-Shared -Final
}

# Résultats gardés sur disque après chaque test : une série interrompue peut reprendre sans rien perdre.
function Save-Progress {
    try {
        @($script:Rows.ToArray()) | Export-Clixml $BilanFile -Encoding UTF8
        Remove-Item $CurrentFile -Force -ErrorAction SilentlyContinue
    }
    catch { Write-Journal "  (sauvegarde du bilan impossible : $($_.Exception.Message))" -NoConsole }
}

# Au retour d'un lanceur figé : le test en cours est noté avec ce que Rempart a réellement fait pendant ce temps.
function Restore-Progress {
    if (Test-Path $BilanFile) { foreach ($r in @(Import-Clixml $BilanFile)) { $script:Rows.Add($r) } }
    if (Test-Path $CurrentFile) {
        $c = Import-Clixml $CurrentFile
        $events = @(Get-RempartEvents ([datetime]$c.StartUtc).AddSeconds(-1) (Get-Date).ToUniversalTime())
        $reaction = Get-Reaction $events
        $script:Rows.Add([pscustomobject]@{ Tag = $c.Tag; Name = $c.Name; Atomic = 'interrompu : test passé'; Rempart = $reaction.Label
                Level = $reaction.Level; PrereqFailed = $true })
        Add-Details ''
        Add-Details ('=' * 100)
        Add-Details "$($c.Tag) : $($c.Name)"
        Add-Details "Le lanceur s'est figé ou arrêté pendant ce test (ou la VM a redémarré) : la série a repris au test suivant."
        Add-Details "Rempart    : $($reaction.Label)"
        foreach ($e in $events) { Add-Details ('  ' + (Format-RempartEvent $e)) }
        Write-Journal "Le lanceur s'était figé pendant $($c.Tag) : test passé, la série continue." Yellow
        Write-Journal "   → Rempart : $($reaction.Label)" $reaction.Color
    }
    Save-Progress
}

# ------------------------------------------------------------------ Vérifications de départ
$transcript = if ($Saved) { 'console-reprise-{0:HHmmss}.txt' -f (Get-Date) } else { 'console.txt' }
Start-Transcript -Path (Join-Path $LocalOut $transcript) -Force | Out-Null
$aborted = $false
try {
    Write-Journal ''
    Write-Journal "=== Rempart - lanceur Atomic Red Team$(if ($Saved) { ' : REPRISE de la série' }) ===" Cyan
    Write-Journal 'Vérification de la VM et de Rempart…' Cyan

    $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 12 -ErrorAction SilentlyContinue
    Add-Env 'Début (local / UTC)' ('{0:dd/MM/yyyy HH:mm:ss} / {1:HH:mm:ss}Z' -f $RunStart, $RunStart.ToUniversalTime())
    Add-Env 'Fuseau horaire' ([TimeZoneInfo]::Local.DisplayName)
    Add-Env 'Machine / utilisateur' "$env:COMPUTERNAME / $env:USERNAME (administrateur : $isAdmin)"
    if ($os) { Add-Env 'Windows' "$($os.Caption) $($os.Version) (build $($os.BuildNumber))" }

    # Service Rempart
    $svc = Get-Service Rempart -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running') {
        Write-Journal '  Service Rempart arrêté : démarrage…' Yellow
        try { Start-Service Rempart -ErrorAction Stop; Start-Sleep -Seconds 10; $svc.Refresh() } catch { }
    }
    $svcState = if (-not $svc) { 'NON INSTALLÉ' } else { [string]$svc.Status }
    Add-Env 'Service Rempart' $svcState $(if ($svcState -eq 'Running') { 'Green' } else { 'Red' })
    if (Test-Path $RempartDll) {
        $dll = Get-Item $RempartDll
        $hash = (Get-FileHash $RempartDll -Algorithm SHA256).Hash.Substring(0, 12)
        Add-Env 'Version de Rempart' ('{0} - compilé le {1:dd/MM/yyyy HH:mm} - empreinte {2}' -f $dll.VersionInfo.FileVersion, $dll.LastWriteTime, $hash)
    }

    # Pilote noyau (il ne redémarre pas tout seul avec la VM)
    $drvState = 'non installé'
    if (Get-Service RempartDrv -ErrorAction SilentlyContinue) {
        $loaded = [bool]((& fltmc.exe filters) -match 'RempartDrv')
        if (-not $loaded -and $isAdmin) {
            Write-Journal '  Pilote noyau installé mais non chargé : chargement (20 s)…' Cyan
            & fltmc.exe load RempartDrv | Out-Null
            Wait-Seconds 20
            $loaded = [bool]((& fltmc.exe filters) -match 'RempartDrv')
        }
        $drvState = if ($loaded) { 'chargé' } else { 'installé mais NON chargé' }
    }
    $todayLog = Join-Path $RempartLogs ('service-{0:yyyyMMdd}.log' -f (Get-Date))
    $lastDriverLine = ''
    if (Test-Path $todayLog) {
        $lastDriverLine = (Select-String -Path $todayLog -Pattern 'Pilote noyau (connecté|déconnecté)' -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 1).Line
    }
    Add-Env 'Pilote noyau' $(if ($lastDriverLine) { "$drvState - dernier état vu par le service : $(Get-Short $lastDriverLine 120)" } else { $drvState })

    # Réglages de Rempart
    $settings = $null
    try { $settings = Get-Content (Join-Path $RempartData 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
    if ($settings) {
        $off = @($settings.shields.PSObject.Properties | Where-Object { -not $_.Value } | ForEach-Object { $_.Name })
        Add-Env 'Mode de réponse / sensibilité' "$($settings.responseMode) / $($settings.sensitivity)"
        Add-Env 'Boucliers désactivés' $(if ($off.Count) { $off -join ', ' } else { 'aucun' })
        Add-Env 'Blocage avant lancement' ([string]$settings.launchBlocking)
        if ($settings.responseMode -eq 'AuditOnly') {
            Add-Warning 'Rempart est en mode « surveillance seule » : il signale mais ne bloque rien.'
        }
    }
    else {
        Add-Warning 'Réglages de Rempart illisibles (settings.json).'
    }

    $exclusions = $null
    try { $exclusions = (Get-Content (Join-Path $RempartData 'exclusions.json') -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
    $exclText = @()
    foreach ($x in $exclusions) { if ($x) { $exclText += "$($x.type): $($x.value)" } }
    Add-Env 'Exclusions de Rempart' $(if ($exclText.Count) { $exclText -join ' | ' } else { 'aucune' })
    $atomicExcluded = @($exclText | Where-Object { $_ -match 'AtomicRedTeam' }).Count -gt 0

    # Sentinelles : actives par défaut (pas de fichier = réglage d'origine)
    $sentinels = $null
    try { $sentinels = (Get-Content (Join-Path $RempartData 'sentinels.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json) } catch { }
    $sentinelsOn = if ($null -eq $sentinels) { $true } else { [bool]$sentinels.enabled }
    Add-Env 'Sentinelles' $(if ($sentinelsOn) { "en patrouille ($(if ($sentinels) { $sentinels.mode } else { 'réglage d''origine' }))" } else { 'au repos' })
    if ($sentinelsOn) {
        Add-Warning 'Les sentinelles patrouillent : mets-les au repos pendant les tests (page Sentinelles, interrupteur en haut à droite), sinon elles peuvent fausser la mesure.'
    }

    # Defender, Atomic, réseau, dossier de résultats
    $mpText = 'indisponible (désactivé ou absent)'
    $mpOn = $false
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $mpOn = [bool]$mp.RealTimeProtectionEnabled
        $mpText = "temps réel=$($mp.RealTimeProtectionEnabled), antivirus=$($mp.AntivirusEnabled), anti-falsification=$($mp.IsTamperProtected)"
    }
    catch { }
    Add-Env 'Windows Defender' $mpText

    $atomicOk = Test-Path $ModulePath
    $atomicVersion = ''
    if ($atomicOk) { try { $atomicVersion = (Import-PowerShellDataFile $ModulePath).ModuleVersion } catch { } }
    Add-Env 'Atomic Red Team' $(if ($atomicOk) { "installé ($AtomicRoot, module $atomicVersion, atomics : $(Test-Path $AtomicsPath))" } else { 'NON INSTALLÉ' })

    $net = 'injoignable'
    try {
        if (Test-NetConnection -ComputerName 'raw.githubusercontent.com' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue) { $net = 'OK' }
    }
    catch { }
    Add-Env 'Accès à GitHub (prérequis)' $net
    Add-Env 'Résultats' $(if ($SharedOut) { "$SharedOut (copie locale : $LocalOut)" } else { "$LocalOut (S: absent : résultats seulement dans la VM)" })
    $script:EnvLines | Set-Content -Path $EnvFile -Encoding UTF8
    Sync-Shared   # trace dans S: dès maintenant, même si la suite est interrompue

    # Décisions
    if ($svcState -ne 'Running') {
        Add-Warning 'Le service Rempart ne tourne pas : les tests ne mesureront rien.'
        if (-not (Read-Continue 'Continuer quand même ?')) { $aborted = $true }
    }
    if (-not $aborted -and $settings -and $settings.responseMode -eq 'AuditOnly') {
        if (-not (Read-Continue 'Rempart est en surveillance seule. Continuer quand même ?')) { $aborted = $true }
    }
    if (-not $aborted -and $mpOn) {
        Add-Warning 'Windows Defender est actif dans la VM : il peut intercepter des tests avant Rempart.'
        if (-not (Read-Continue 'Continuer avec Defender actif ?')) { $aborted = $true }
    }
    if (-not $aborted -and $atomicOk -and -not $atomicExcluded) {
        Add-Warning "Le dossier du module Atomic n'est pas exclu de Rempart : Rempart risque de bloquer Atomic lui-même. Exclusions et règles > Ajouter un dossier : C:\AtomicRedTeam\invoke-atomicredteam"
        if (-not (Read-Continue 'Continuer sans cette exclusion ?')) { $aborted = $true }
    }
    if (-not $aborted -and $net -ne 'OK' -and -not $VerifSeule) {
        Add-Warning "GitHub injoignable : les prérequis à télécharger échoueront (les tests concernés ne tourneront pas vraiment)."
    }
    if (-not $atomicOk -and -not $VerifSeule) {
        Add-Warning "Atomic Red Team introuvable dans $AtomicRoot : installe-le d'abord (voir le wiki officiel)."
        $aborted = $true
    }

    if ($VerifSeule) {
        # Contrôle de la lecture des journaux de Rempart sur les 30 dernières minutes.
        $recent = @(Get-RempartEvents (Get-Date).ToUniversalTime().AddMinutes(-30) (Get-Date).ToUniversalTime())
        Write-Journal ''
        Write-Journal "Événements Rempart des 30 dernières minutes : $($recent.Count)" Cyan
        Add-Details "Événements Rempart des 30 dernières minutes ($($recent.Count)) :"
        foreach ($e in $recent) { Add-Details ('  ' + (Format-RempartEvent $e)) }
        $svcLines = @(Get-ServiceLines (Get-Date).AddMinutes(-30) (Get-Date))
        Add-Details "Journal du service Rempart des 30 dernières minutes ($($svcLines.Count) lignes) :"
        foreach ($l in $svcLines) { Add-Details ('  ' + $l) }
        $script:Finished = $true
    }
    elseif (-not $aborted) {
        try {
            Import-Module $ModulePath -Force -ErrorAction Stop
            Write-Journal '  Module Atomic chargé.' Green
        }
        catch {
            Add-Warning "Module Atomic impossible à charger ici : $($_.Exception.Message) (la liste des tests sera lue directement)."
        }

        # ------------------------------------------------------------------ Choix des tests
        $plan = @()
        if ($Saved) {
            $plan = @($Saved.Plan)
            Restore-Progress
        }
        else { foreach ($tech in $techList) {
            $all = Get-TechniqueTests $tech
            if ($null -eq $all) {
                Add-Warning "Technique $tech introuvable dans $AtomicsPath (nom exact ? atomics téléchargés ?)."
                continue
            }
            $display = if (@($all).Count) { @($all)[0].Display } else { '' }
            $windows = @($all | Where-Object { $_.Platforms -match 'windows' })
            Write-Journal ''
            Write-Journal "Tests Windows de $tech ($display) : $($windows.Count) sur $(@($all).Count)" Cyan
            foreach ($t in $windows) {
                $flags = @($t.Executor)
                if ($t.HasDeps) { $flags += 'prérequis' }
                if ($t.Executor -eq 'manual') { $flags += $(if ($ManualEquivalents.ContainsKey("$tech-$($t.Number)")) { 'MANUEL : rejoué par le labo' } else { 'MANUEL : ignoré' }) }
                Write-Journal ('  {0,3}  {1}  [{2}]' -f $t.Number, (Get-Short $t.Name 70), ($flags -join ', '))
            }
            if ($windows.Count -eq 0) { continue }

            $selection = if ($Tests -match '^\s*(tous|all|\*)\s*$') { '' } else { $Tests }
            if (-not $selection -and -not $Tests -and -not $Enchaine) {
                Sync-Shared
                $selection = Read-Answer ">>> Entrée = lancer TOUS ces tests, ou tape les numéros voulus (ex. 7,9,12) puis Entrée" 30 'lancement de tous les tests'
            }
            $chosen = $windows
            if ($selection) {
                # Deux écritures : « 7,9,12 » (numéros, pour chaque technique) ou « T1218.005-1,T1059.001-20 »
                # (test précis : seuls les numéros dont la technique correspond sont retenus ici).
                $items = @($selection -split '[,; ]+' | Where-Object { $_ })
                $numbers = @($items | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
                foreach ($it in $items) {
                    if ($it -match '^(T\d{4}(?:\.\d{3})?)-(\d+)$' -and $Matches[1] -eq $tech) { $numbers += [int]$Matches[2] }
                }
                $chosen = @($windows | Where-Object { $numbers -contains $_.Number })
            }
            Write-Journal "  Sélection pour $tech : $(if ($selection) { $selection } else { 'tous' }) → $($chosen.Count) test(s)" -NoConsole
            foreach ($t in $chosen) { $plan += [pscustomobject]@{ Tech = $tech; Test = $t } }
        } }
        if (-not $Saved) {
            try {
                [pscustomobject]@{ Techniques = ($techList -join ','); TimeoutSeconds = $TimeoutSeconds; SansPrerequis = [bool]$SansPrerequis
                    SansNettoyage = [bool]$SansNettoyage; RunStart = $RunStart; Plan = $plan; Enchaine = [bool]$Enchaine; Partage = $Partage } | Export-Clixml $PlanFile -Depth 4 -Encoding UTF8
                Save-Progress
            }
            catch { Write-Journal "  (plan non sauvegardé : $($_.Exception.Message))" -NoConsole }
        }

        # ------------------------------------------------------------------ Exécution
        $total = $plan.Count
        $k = 0
        Write-Journal ''
        Write-Journal "=== $total test(s) à lancer. Ne touche à rien pendant la série : le lanceur gère tout. ===" Cyan
        foreach ($item in $plan) {
            $k++
            $tech = $item.Tech
            $t = $item.Test
            $tag = '{0}-{1}' -f $tech, $t.Number
            if (@($script:Rows | Where-Object { $_.Tag -eq $tag }).Count) { continue }   # déjà fait (reprise de série)
            $prefix = Join-Path $LocalOut ('tests\{0}-{1:D2}' -f $tech, $t.Number)
            Write-Journal ''
            Write-Journal ("[{0}/{1}] {2} : {3}" -f $k, $total, $tag, $t.Name) Cyan
            $script:CurrentTitle = "Test $k/$total - $tag : $($t.Name)"
            try { [pscustomobject]@{ Tag = $tag; Name = $t.Name; StartUtc = [DateTime]::UtcNow } | Export-Clixml $CurrentFile -Encoding UTF8 } catch { }
            Sync-Shared

            # ARejouer : test à refaire par rejouer-rates.cmd (rien vu, arrêté par Defender ou Windows avant Rempart, étape guidée
            # non faite, erreur du lanceur). Cause : qui a empêché le test de tourner, le cas échéant.
            $row = [pscustomobject]@{ Tag = $tag; Name = $t.Name; Atomic = ''; Rempart = ''; Level = 0; PrereqFailed = $false; ARejouer = $false; Cause = '' }
            $equivalent = if ($t.Executor -eq 'manual') { $ManualEquivalents[$tag] } else { $null }
            if ($equivalent) { Write-Journal "   Test manuel d'Atomic, rejoué par le labo ($equivalent)." DarkCyan }
            if ($t.Executor -eq 'manual' -and -not $equivalent) {
                $row.Atomic = 'test manuel (ignoré)'; $row.Rempart = '-'; $row.Level = -1
                $script:Rows.Add($row)
                Save-Progress
                Write-Journal '   Test manuel : ignoré.' DarkGray
                continue
            }

            try {
                # Defender : simple relevé avant chaque test (le labo ne change jamais ses réglages).
                $mpBefore = Get-DefenderState
                $testStart = Get-Date
                $before = Get-ProcSnapshot

                # 1. Prérequis
                $prereqEvents = @(); $prereqFailed = $false; $pre = $null
                if ($t.HasDeps -and -not $SansPrerequis) {
                    Write-Journal '   1) Prérequis (outils du test)…'
                    $pre = Invoke-Step $tech $t.Number 'prerequis' 300 "$prefix-1-prerequis.txt"
                    Wait-Seconds 2
                    $prereqEvents = @(Get-RempartEvents $pre.Start.ToUniversalTime().AddSeconds(-1) (Get-Date).ToUniversalTime())
                    $preText = ''
                    if (Test-Path "$prefix-1-prerequis.txt") { $preText = Get-Content "$prefix-1-prerequis.txt" -Raw -Encoding UTF8 }
                    if ($preText -match 'failed to meet|not met|ERREUR' -or $pre.KilledByLauncher -or $pre.LaunchError) {
                        $prereqFailed = $true
                        Write-Journal '      Certains prérequis n''ont pas pu être préparés (détail dans le rapport).' Yellow
                    }
                    else {
                        Write-Journal '      Prérequis prêts.' DarkGreen
                    }
                    if ($prereqEvents.Count) { Write-Journal "      Rempart a réagi pendant les prérequis : $($prereqEvents.Count) événement(s)." Yellow }
                }

                # 2. Exécution (sautée si l'on a demandé à passer pendant les prérequis)
                if ($pre -and $pre.SkippedByUser) {
                    $ex = $pre
                }
                else {
                    Write-Journal '   2) Exécution du test…'
                    $ex = Invoke-Step $tech $t.Number 'execution' ($TimeoutSeconds + 60) "$prefix-2-execution.txt"
                }
                if ($equivalent -and $ex.ExitCode -eq 93) {
                    # Étape guidée non faite dans le délai : le test n'a pas tourné, il ne compte ni pour ni contre Rempart.
                    $row.Atomic = 'test manuel non fait (ignoré)'; $row.Rempart = '-'; $row.Level = -1; $row.ARejouer = $true
                    $script:Rows.Add($row)
                    Write-Journal '   Étape guidée non faite : test ignoré.' DarkGray
                    Add-Details ''
                    Add-Details ('=' * 100)
                    Add-Details "$tag : $($t.Name)"
                    Add-Details "Test manuel : étape guidée non faite dans le délai, test ignoré ($equivalent)."
                    Save-Progress
                    continue
                }
                Wait-Seconds $SettleSeconds
                $execEndUtc = (Get-Date).ToUniversalTime()
                $execEvents = @(Get-RempartEvents $ex.Start.ToUniversalTime().AddSeconds(-1) $execEndUtc)
                $svcLines = @(Get-ServiceLines $ex.Start.AddSeconds(-1) (Get-Date))
                $exText = ''
                if (Test-Path "$prefix-2-execution.txt") { $exText = Get-Content "$prefix-2-execution.txt" -Raw -Encoding UTF8 }
                $timedOut = $exText -match 'timed out'
                # Programme de test qui abandonne de lui-même avant d'agir (ex. : il attend le message anglais
                # « The operation completed successfully » alors que Windows répond en français).
                $selfFailed = $exText -match '\[!\]\s*Error|Error calling|\bpanic:'
                # (accents parfois mal transcrits par la console : « r├⌐ussi »)
                $frenchQuirk = $selfFailed -and ($exText -match 'op.{1,3}ration a r.{1,3}ussi|completed successfully')
                $exitCodes = (@([regex]::Matches($exText, '(?im)exit code:?\s*(-?\d+)') | ForEach-Object { $_.Groups[1].Value }) -join ', ')
                # Le programme du test (cmd.exe, powershell.exe) n'a même pas pu démarrer : Windows a refusé sa création.
                $startDenied = $exText -match '(?i)\bStart\b.{0,50}(Acc.{1,3}s refus|Access is denied)'
                # Ce que Defender et le contrôle des applications de Windows ont fait pendant le test (prérequis compris).
                $mpEvents = @(Get-DefenderEvents $testStart.AddSeconds(-1) (Get-Date))
                $mpBlocks = @($mpEvents | Where-Object { $_.Blocks })

                # 3. Processus apparus pendant le test et toujours là (ceux lancés par le test en premier)
                $after = Get-ProcSnapshot
                $stepPids = @($ex.Pid) + $(if ($pre) { @($pre.Pid) } else { @() })
                $parentOf = @{}
                foreach ($v in $after.Values) { $parentOf[[int]$v.ProcessId] = [int]$v.ParentProcessId }
                $newProcs = @(foreach ($key in $after.Keys) {
                        if ($before.ContainsKey($key)) { continue }
                        $proc = $after[$key]
                        $fromTest = $false
                        $cursor = [int]$proc.ParentProcessId
                        for ($depth = 0; $depth -lt 8 -and $cursor -gt 4; $depth++) {
                            if ($stepPids -contains $cursor) { $fromTest = $true; break }
                            if (-not $parentOf.ContainsKey($cursor)) { break }
                            $cursor = $parentOf[$cursor]
                        }
                        $proc | Add-Member -NotePropertyName FromTest -NotePropertyValue $fromTest -Force
                        $proc
                    }) | Sort-Object -Property @{ Expression = { -not $_.FromTest } }, ProcessId
                $closed = @()
                $stillPaused = @($execEvents + $prereqEvents | Where-Object { $_.action -eq 'Suspended' -and $_.pid } |
                    Where-Object { Get-Process -Id $_.pid -ErrorAction SilentlyContinue })
                foreach ($e in $stillPaused) {
                    Stop-Process -Id $e.pid -Force -ErrorAction SilentlyContinue
                    $closed += "$($e.processName) PID $($e.pid) (resté en pause dans Rempart)"
                }
                foreach ($sp in @(Get-SuspendedSince $testStart.AddSeconds(-1))) {
                    Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue
                    $closed += "$($sp.ProcessName).exe PID $($sp.Id) (resté figé en pause)"
                }

                # 4. Nettoyage
                $cleanEvents = @()
                if (-not $SansNettoyage -and $t.Cleanup) {
                    Write-Journal '   3) Nettoyage du test…'
                    $cl = Invoke-Step $tech $t.Number 'nettoyage' 180 "$prefix-3-nettoyage.txt"
                    Wait-Seconds 2
                    $cleanEvents = @(Get-RempartEvents $cl.Start.ToUniversalTime() (Get-Date).ToUniversalTime())
                }
                foreach ($p in $newProcs) {
                    $base = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
                    if (-not (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue)) { continue }
                    if ($GuiLeftovers -contains $base) {
                        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
                        $closed += "$($p.Name) PID $($p.ProcessId) (fenêtre ouverte par le test)"
                    }
                    elseif ($p.FromTest) {
                        # Lancé par le test et toujours là après son nettoyage : il ne doit pas gêner les tests suivants.
                        $closed += "$($p.Name) PID $($p.ProcessId) (laissé ouvert par le test) : $(Stop-Tree ([int]$p.ProcessId))"
                    }
                }

                # 5. Bilan du test
                $reaction = Get-Reaction (@($prereqEvents) + @($execEvents))
                # Le pilote a refusé le lancement (« Accès refusé » dans la sortie Atomic) mais l'événement manque au journal
                # d'activité : la trace écrite par le service dans son propre journal fait foi.
                if ($reaction.Level -lt 4) {
                    $refused = @($svcLines | Where-Object { $_ -match 'Lancement refus. avant d.marrage' }) | Select-Object -First 1
                    if ($refused) {
                        $reaction = [pscustomobject]@{ Level = 4; Label = 'BLOQUÉ / ARRÊTÉ (journal du service)'; Color = 'Green'; Event = $null }
                    }
                }
                # Arrêté AVANT Rempart : le programme du test n'a pas pu démarrer et Rempart n'a rien vu passer (aucun refus
                # de sa part : il en garde toujours la trace). Le test n'a pas tourné : il ne compte ni pour ni contre Rempart.
                $interceptedBy = ''
                if ($reaction.Level -eq 0 -and ($startDenied -or $mpBlocks.Count)) {
                    $interceptedBy = if ($mpBlocks.Count) { 'Defender' } else { 'Windows' }
                    $reaction = [pscustomobject]@{ Level = 0; Label = "NON TESTÉ (arrêté par $interceptedBy avant Rempart)"; Color = 'DarkYellow'; Event = $null }
                }
                $atomicStatus = if ($ex.LaunchError) { 'étape non démarrée (bloquée ?)' }
                elseif ($interceptedBy -eq 'Defender') { 'arrêté par Microsoft Defender avant Rempart' }
                elseif ($interceptedBy) { 'non démarré : lancement refusé par Windows (« Accès refusé »)' }
                elseif ($ex.SkippedByUser -and $ex.PausedByRempart) { "passé : processus en pause" }
                elseif ($ex.SkippedByUser) { "passé à ta demande" }
                elseif ($ex.KilledByLauncher) { 'bloqué : fermé par le lanceur' }
                elseif ($timedOut) { "délai dépassé ($TimeoutSeconds s) : fermé par Atomic" }
                elseif ($selfFailed) { "le test a échoué de lui-même$(if ($frenchQuirk) { ' (Windows en français)' })" }
                elseif ($prereqFailed) { "prérequis manquants$(if ($exitCodes) { " (codes $exitCodes)" })" }
                elseif ($exitCodes) { "terminé (codes $exitCodes)" }
                else { "terminé (lanceur : code $($ex.ExitCode))" }
                if ($equivalent) { $atomicStatus = "[manuel rejoué] $atomicStatus" }
                $notes = @(Get-Interpretation $reaction $prereqEvents $ex $timedOut ($prereqFailed -or $selfFailed) $execEvents)
                if ($equivalent) { $notes += "Test manuel d'Atomic (aucune commande fournie), rejoué par le labo : $equivalent." }
                if ($selfFailed -and $reaction.Level -eq 0) {
                    $notes = @($notes | Where-Object { $_ -notmatch '^Prérequis manquants' })
                    $notes += $(if ($frenchQuirk) {
                            "Le programme du test a abandonné avant d'agir : il attend le message anglais « The operation completed successfully » et Windows lui répond en français. Aucune injection n'a eu lieu ; son lancement aurait dû être noté : à rejouer."
                        } else {
                            "Le programme du test a signalé une erreur et s'est arrêté avant d'agir. Aucune action à bloquer ; son lancement aurait dû être noté : à rejouer."
                        })
                }
                if ($ex.SkippedByUser -and $reaction.Level -eq 0) {
                    $notes = @($notes | Where-Object { $_ -notmatch '^(Prérequis manquants|À ANALYSER)' })
                    $notes += $(if ($ex.PausedByRempart) { "Un processus du test est resté figé en pause : le lanceur est passé au test suivant sans attendre la fin du délai." }
                        else { "Test passé à ta demande avant sa fin : on ne peut rien conclure sur Rempart." })
                }
                if ($interceptedBy) {
                    $notes = @($notes | Where-Object { $_ -notmatch '^(Prérequis manquants|À ANALYSER)' })
                    $mpFirst = $mpBlocks | Select-Object -First 1
                    $notes += $(if ($interceptedBy -eq 'Defender') {
                            "Microsoft Defender a arrêté le test avant que Rempart ne le voie ($($mpFirst.What) : $(Get-Short $mpFirst.Text 160)). Le test n'a pas tourné : rien à conclure sur Rempart. À rejouer avec Defender coupé (rejouer-rates.cmd)."
                        } else {
                            "Windows a refusé de démarrer le programme du test (« Accès refusé »), avant que Rempart ne le voie : Rempart n'a rien refusé (il en garde toujours la trace). Defender au départ du test : $($mpBefore.Text). Le test n'a pas tourné : à rejouer (rejouer-rates.cmd)."
                        })
                }
                $duration = [int]($ex.End - $ex.Start).TotalSeconds

                $row.Atomic = $atomicStatus
                $row.Rempart = $reaction.Label
                $row.Level = $reaction.Level
                $row.PrereqFailed = ($prereqFailed -or $selfFailed -or $ex.SkippedByUser -or ($ex.LaunchError -and $script:SystemStuck) -or [bool]$interceptedBy)
                $row.Cause = $interceptedBy
                # Échoué de lui-même sans que Rempart ne voie rien : le programme du test a pourtant démarré, et son lancement
                # (programme inconnu, outil détourné) doit être vu. Ne compte pas contre Rempart, mais se rejoue (le 09/12 sans
                # pilote, T1055-9 à 12 étaient dans ce cas : lancement trop bref perdu, vu avec le pilote).
                $row.ARejouer = ($reaction.Level -eq 0 -and (-not $row.PrereqFailed -or [bool]$interceptedBy -or $ex.SkippedByUser -or $selfFailed)) -or
                    ($ex.LaunchError -and $reaction.Level -lt 1)
                $script:Rows.Add($row)

                $first = if ($reaction.Event) { ' - ' + (Get-Short $reaction.Event.title 90) } else { '' }
                Write-Journal ("   → Atomic : {0}" -f $atomicStatus)
                Write-Journal ("   → Rempart : {0}{1}" -f $reaction.Label, $first) $reaction.Color
                foreach ($n in $notes) { Write-Journal "     · $n" DarkGray }

                # Détail pour le rapport
                Add-Details ''
                Add-Details ('=' * 100)
                Add-Details "$tag : $($t.Name)"
                Add-Details ('GUID {0} | exécuteur {1} | admin requis {2} | prérequis {3}' -f $t.Guid, $t.Executor, $t.Elevation, $t.HasDeps)
                if ($pre) { Add-Details ('Prérequis  : {0:HH:mm:ss} → {1:HH:mm:ss} (code {2}{3})' -f $pre.Start, $pre.End, $pre.ExitCode, $(if ($pre.KilledByLauncher) { ', fermé par le lanceur' } else { '' })) }
                Add-Details ('Exécution  : {0:HH:mm:ss} → {1:HH:mm:ss} ({2} s) - UTC {3:HH:mm:ss}Z → {4:HH:mm:ss}Z - processus de l''étape PID {5}' -f
                    $ex.Start, $ex.End, $duration, $ex.Start.ToUniversalTime(), $ex.End.ToUniversalTime(), $ex.Pid)
                Add-Details "Atomic     : $atomicStatus"
                Add-Details "Rempart    : $($reaction.Label)"
                Add-Details "Defender   : $($mpBefore.Text) (au départ du test)"
                foreach ($n in $notes) { Add-Details "Analyse    : $n" }
                Add-Details '--- Description du test (Atomic) ---'
                Add-Details (Get-Short $t.Description 900)
                if ($t.Command) {
                    Add-Details '--- Commande du test (Atomic, extrait) ---'
                    Add-Details (Get-Short $t.Command 1500)
                }
                Add-Details "--- Rempart pendant les prérequis ($($prereqEvents.Count)) ---"
                foreach ($e in $prereqEvents) { Add-Details ('  ' + (Format-RempartEvent $e)) }
                Add-Details "--- Rempart pendant l'exécution ($($execEvents.Count)) ---"
                foreach ($e in $execEvents) { Add-Details ('  ' + (Format-RempartEvent $e)) }
                Add-Details "--- Rempart pendant le nettoyage ($($cleanEvents.Count)) ---"
                foreach ($e in $cleanEvents) { Add-Details ('  ' + (Format-RempartEvent $e)) }
                Add-Details "--- Defender et contrôle des applications de Windows pendant le test ($($mpEvents.Count)) ---"
                foreach ($e in $mpEvents) { Add-Details ('  {0:HH:mm:ss} [{1}] {2} : {3}' -f $e.Time, $e.Id, $e.What, $e.Text) }
                Add-Details "--- Journal du service Rempart pendant l'exécution ($($svcLines.Count) lignes) ---"
                foreach ($l in ($svcLines | Select-Object -First 80)) { Add-Details ('  ' + $l) }
                $notable = @(($exText -split "`r?`n") | Where-Object {
                        $_ -match 'error|erreur|exception|denied|refus|not recognized|cannot|impossible|failed|échec|blocked|bloqu|virus|malicious|timed out|elevation|exit code'
                    } | Select-Object -First 25)
                Add-Details "--- Lignes notables de la sortie Atomic ($($notable.Count)) ---"
                foreach ($l in $notable) { Add-Details ('  ' + (Get-Short $l 300)) }
                Add-Details "--- Processus apparus pendant le test et encore ouverts ($($newProcs.Count)) ---"
                foreach ($p in ($newProcs | Select-Object -First 30)) {
                    Add-Details ('  {0}{1} PID {2} (parent {3}) : {4}' -f $(if ($p.FromTest) { '[lancé par le test] ' } else { '' }),
                        $p.Name, $p.ProcessId, $p.ParentProcessId, (Get-Short ([string]$p.CommandLine) 250))
                }
                if ($closed.Count) {
                    Add-Details '--- Fermés par le lanceur ---'
                    foreach ($c in $closed) { Add-Details "  $c" }
                }
                Add-Details ('--- Fichiers : tests\{0}-{1:D2}-*.txt ---' -f $tech, $t.Number)
            }
            catch {
                Write-Journal "   Erreur du lanceur sur ce test : $($_.Exception.Message) (on passe au suivant)" Red
                Add-Details ''
                Add-Details "$tag : ERREUR DU LANCEUR : $($_.Exception.Message)"
                Add-Details ($_.ScriptStackTrace)
                $row.Atomic = 'erreur du lanceur'; $row.Rempart = '?'; $row.Level = -1; $row.ARejouer = $true
                $script:Rows.Add($row)
            }

            Save-Progress
            Copy-RempartLogs
            Sync-Shared
            if ($script:SystemStuck) { break }   # reprise au test suivant après redémarrage (tout-tester.ps1)
            Wait-Seconds 3   # sépare les réactions de Rempart d'un test à l'autre
        }
        $script:Finished = $true
    }
}
finally {
    Write-Journal ''
    Write-Journal 'Rassemblement des journaux de Rempart et écriture du rapport…' Cyan
    try { Write-FinalReport } catch { Write-Journal "Écriture du rapport incomplète : $($_.Exception.Message)" Red }
    try { Stop-Transcript | Out-Null } catch { }
    Sync-Shared -Final
    # « fini » seulement si la série est vraiment finie (ou annulée) : sinon le garde la reprend au test suivant.
    $script:PulseState = if ($script:Finished -or $aborted) { 'fini' } elseif ($script:SystemStuck) { 'bloque' } else { 'interrompu' }
    Set-Pulse $(if ($script:PulseState -eq 'fini') { 'série terminée' } else { 'série interrompue' })

    $where = if ($SharedOut) { $SharedOut } else { $LocalOut }
    Write-Host ''
    if ($aborted) {
        Write-Host '==================================================================' -ForegroundColor Yellow
        Write-Host ' SÉRIE ANNULÉE (voir les avertissements ci-dessus).' -ForegroundColor Yellow
    }
    elseif ($script:Finished) {
        Write-Host '==================================================================' -ForegroundColor Green
        Write-Host (' TERMINÉ à {0:HH:mm:ss} - {1} test(s).' -f (Get-Date), $script:Rows.Count) -ForegroundColor Green
    }
    else {
        Write-Host '==================================================================' -ForegroundColor Yellow
        Write-Host ' SÉRIE INTERROMPUE - les résultats déjà obtenus sont sauvegardés.' -ForegroundColor Yellow
    }
    Write-Host " Résultats : $where" -ForegroundColor Cyan
    Write-Host ' Tu peux dire à Claude : « C''est fini ».' -ForegroundColor Cyan
    Write-Host '==================================================================' -ForegroundColor Cyan
    if (-not $Sortie -and -not $Enchaine) { Read-Host 'Appuie sur Entrée pour fermer' | Out-Null }
}
