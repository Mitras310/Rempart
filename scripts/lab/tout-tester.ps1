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

  Exemples :
    tout-tester.cmd                (demande le profil : Complet par défaut après 30 s)
    tout-tester.cmd essentiel      (les techniques les plus utilisées par les vrais virus, environ deux fois plus court)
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
    [string]$Techniques = ''    # essais : remplace la liste du profil
)

# ------------------------------------------------------------------ Droits administrateur
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $SansElevation) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Profil) { $argList += @('-Profil', $Profil) }
    if ($Reprise) { $argList += @('-Reprise', "`"$Reprise`"") }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

$ErrorActionPreference = 'Continue'
try { $Host.UI.RawUI.WindowTitle = 'Rempart - tous les tests (laisse cette fenêtre ouverte)' } catch { }

try {
    Add-Type -Namespace RempartLab -Name ToutNative -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr handle, out uint mode);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr handle, uint mode);
[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);
'@
    # Un clic dans la console la fige (mode « Sélection ») : désactivé.
    $stdin = [RempartLab.ToutNative]::GetStdHandle(-10)
    [uint32]$conMode = 0
    if ([RempartLab.ToutNative]::GetConsoleMode($stdin, [ref]$conMode)) {
        [void][RempartLab.ToutNative]::SetConsoleMode($stdin, (($conMode -band (-bnot 0x40)) -bor 0x80))
    }
    # Pas de mise en veille ni d'écran éteint pendant la série (rendu à la fin, ou à la fermeture de la fenêtre).
    [void][RempartLab.ToutNative]::SetThreadExecutionState([uint32]'0x80000003')
}
catch { }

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

# Copie dans S: : 60 s au plus, sans jamais bloquer la série.
function Sync-Shared {
    if (-not $script:S.Shared) { return }
    try {
        $p = Start-Process robocopy.exe -ArgumentList "`"$($script:S.Local)`"", "`"$($script:S.Shared)`"", '/E', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP' `
            -WindowStyle Hidden -PassThru
        if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { } }
    }
    catch { }
}

# Ferme un processus et ses enfants, 15 s au plus.
function Stop-Tree([int]$Id) {
    if ($Id -le 4 -or $Id -eq $PID) { return }
    try {
        $k = Start-Process taskkill.exe -ArgumentList '/PID', $Id, '/T', '/F' -WindowStyle Hidden -PassThru
        if (-not $k.WaitForExit(15000)) { $k.Kill() }
    }
    catch { }
    Stop-Process -Id $Id -Force -ErrorAction SilentlyContinue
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

# Question avec compte à rebours : sans réponse, la valeur par défaut s'applique.
function Read-Choice([string]$Prompt, [int]$Seconds) {
    Write-Host ''
    Write-Host $Prompt -ForegroundColor Yellow
    $deadline = (Get-Date).AddSeconds($Seconds)
    $shown = -1
    try {
        while ((Get-Date) -lt $deadline) {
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

# Reprise après un redémarrage de la VM : une tâche « à l'ouverture de session » relance ce script.
# Créée par un petit programme à part : si Rempart s'en méfie et le bloque, la série continue quand même.
function Set-ResumeTask([bool]$On) {
    if ($SansElevation) { return }
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $helper = Join-Path $script:S.Local 'reprise-auto.ps1'
    $code = if ($On) {
        @"
`$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "$PSCommandPath" -Reprise "$($script:S.Local)"'
`$t = New-ScheduledTaskTrigger -AtLogOn -User '$user'
`$t.Delay = 'PT45S'
`$p = New-ScheduledTaskPrincipal -UserId '$user' -LogonType Interactive -RunLevel Highest
`$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName '$TaskName' -Action `$a -Trigger `$t -Principal `$p -Settings `$s -Force -ErrorAction Stop | Out-Null
"@
    }
    else { "Unregister-ScheduledTask -TaskName '$TaskName' -Confirm:`$false -ErrorAction SilentlyContinue" }
    try {
        [IO.File]::WriteAllText($helper, $code, (New-Object Text.UTF8Encoding($true)))
        $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$helper`"" -WindowStyle Hidden -PassThru
        $null = $p.Handle
        if (-not $p.WaitForExit(30000)) { Stop-Tree $p.Id; throw 'pas de réponse en 30 s' }
        if ($On -and $p.ExitCode -ne 0) { throw "code $($p.ExitCode)" }
        if ($On) { Write-Step 'Reprise automatique prête : si la VM redémarre, la série reprendra seule à l''ouverture de la session.' DarkGreen }
    }
    catch {
        if ($On) { Add-Warning "Reprise automatique après redémarrage indisponible ($($_.Exception.Message)) : en cas de redémarrage, relance tout-tester.cmd, il reprendra où il en était." }
    }
    finally { Remove-Item $helper -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------------ Nouvelle série ou reprise ?
if (-not $Reprise -and -not $Nouvelle -and -not $Techniques) {
    $unfinished = Get-ChildItem $outRoot -Directory -Filter 'complet-*' -ErrorAction SilentlyContinue |
        Where-Object { (Test-Path (Join-Path $_.FullName 'etat.xml')) -and $_.LastWriteTime -gt (Get-Date).AddHours(-48) } |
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
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $local = Join-Path $outRoot "complet-$stamp"
    New-Item -ItemType Directory -Force $local | Out-Null
    $S = [pscustomobject]@{
        Local = $local; Shared = $(if (-not $Sortie -and (Test-Path 'S:\')) { Join-Path 'S:\' "complet-$stamp" } else { '' })
        RunStart = (Get-Date); Profil = ''; Techniques = @(); Fire = $null; LabSim = $null; AtomicDone = $false; AtomicRestarts = 0
        Warnings = @(); Reprises = 0; Fini = $false
    }
}
$script:S = $S
$script:Journal = Join-Path $S.Local 'journal.txt'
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
    else {
        Write-Banner 'REMPART - TOUS LES TESTS EN UNE SEULE FOIS'
        Write-Step 'Tu peux partir : tout s''enchaîne seul, même si Rempart met un test en pause ou si la VM redémarre.'
        Write-Step 'Ne réponds à aucune alerte de Rempart pendant la série.'
    }
    Write-Step "Résultats : $(if ($S.Shared) { "$($S.Shared) (copie : $($S.Local))" } else { $S.Local })"
    Save-State
    Set-ResumeTask $true

    # ------------------------------------------------------------------ Vérifications (à chaque départ, reprise comprise)
    $svc = Get-Service Rempart -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running' -and -not $SansElevation) {
        Write-Step 'Service Rempart arrêté : démarrage…' Yellow
        try { Start-Service Rempart -ErrorAction Stop; Start-Sleep -Seconds 10; $svc.Refresh() } catch { }
    }
    if (-not $svc -or $svc.Status -ne 'Running') { Add-Warning 'Le service Rempart ne tourne pas : les tests ne mesureront rien.' }

    # Pilote noyau : il ne redémarre pas tout seul avec la VM.
    if (-not $SansElevation -and (Get-Service RempartDrv -ErrorAction SilentlyContinue) -and -not ((& fltmc.exe filters) -match 'RempartDrv')) {
        Write-Step 'Chargement du pilote noyau Rempart (20 s)…' Cyan
        & fltmc.exe load RempartDrv | Out-Null
        Start-Sleep -Seconds 20
    }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.RealTimeProtectionEnabled) { Add-Warning 'Windows Defender est actif dans la VM : il peut arrêter certains tests avant Rempart.' }
    }
    catch { }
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
            $fp = Start-Process $ServiceExe -ArgumentList '--firewall-check' -NoNewWindow -PassThru -RedirectStandardOutput $out
            $null = $fp.Handle
            if (-not $fp.WaitForExit(180000)) { Stop-Tree $fp.Id; Add-Warning 'La vérification du pare-feu ne finissait pas (3 min) : arrêtée.' }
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
            $lp = Start-Process $LabSimExe -NoNewWindow -PassThru
            $null = $lp.Handle
            if (-not $lp.WaitForExit(900000)) { Stop-Tree $lp.Id; Add-Warning 'Le banc d''essai ne finissait pas (15 min) : arrêté, la série continue.' }
            Remove-Item Env:REMPART_LAB_OUT -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3   # laisse Rempart finir sa dernière réaction
            $report = Get-ChildItem $labDir -Filter 'rapport-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
            $bilan = if ($report) { (Select-String -Path $report.FullName -Pattern '^Bilan :' -Encoding UTF8 | Select-Object -Last 1).Line } else { '' }
            $failedLines = if ($report) { @(Select-String -Path $report.FullName -Pattern '^ÉCHEC' -Encoding UTF8 | ForEach-Object { $_.Line }) } else { @() }
            $S.LabSim = [pscustomobject]@{ Text = $(if ($bilan) { $bilan -replace '^Bilan :\s*', '' } else { 'rapport introuvable' }); Failed = $failedLines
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
        foreach ($t in $techList) { $c = Get-TestCount $t; if ($c -gt 0) { $total += $c } }
        Write-Banner ("ÉTAPE 3/3 : ATOMIC RED TEAM ({0} techniques, {1} tests, environ {2})" -f $techList.Count, $total, (Format-Duration ($total * $SecondsPerTest)))
        Write-Step 'Le lanceur s''ouvre dans une autre fenêtre, surveillé par un « garde » (fenêtre réduite). Cette fenêtre-ci les surveille tous les deux.'
        $garde = Join-Path $PSScriptRoot 'garde-atomic.ps1'
        $pulseFile = Join-Path $S.Local 'battement.txt'
        $stopFile = Join-Path $S.Local 'arret-demande.txt'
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
                $list += @('-Techniques', ($techList -join ','), '-Tests', 'tous', '-Enchaine', '-Sortie', "`"$($S.Local)`"", '-Nom', 'atomic')
                if ($S.Shared) { $list += @('-Partage', "`"$($S.Shared)`"") }
            }
            if ($SansElevation) { $list += @('-AtomicRoot', "`"$AtomicRoot`"") }
            Remove-Item $pulseFile -Force -ErrorAction SilentlyContinue
            $g = Start-Process powershell.exe -ArgumentList $list -WindowStyle Minimized -PassThru
            $null = $g.Handle
            $nextNews = 60
            $lastPulse = ''
            $silent = [Diagnostics.Stopwatch]::StartNew()
            while (-not $g.WaitForExit(2000)) {
                $b = Read-Pulse $pulseFile
                if ($b['utc'] -and $b['utc'] -ne $lastPulse) { $lastPulse = $b['utc']; $silent.Restart() }
                # Le garde ne s'occupe plus de rien depuis 10 minutes (figé ou mis en pause) : on reprend la main.
                if ($silent.Elapsed.TotalMinutes -ge 10) {
                    Write-Step 'Plus aucun signe de vie du lanceur ni du garde depuis 10 min : fermeture et reprise au test suivant.' Yellow
                    Stop-Tree $g.Id
                    if ($b['etape']) { Stop-Tree ([int]('0' + $b['etape'])) }
                    if ($b['lanceur']) { Stop-Tree ([int]('0' + $b['lanceur'])) }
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
    # ------------------------------------------------------------------ Rapport global
    $S.Fini = $true
    $end = Get-Date
    $techList = @($S.Techniques)
    $r = New-Object System.Collections.Generic.List[string]
    $r.Add('REMPART - BILAN DE TOUS LES TESTS')
    $r.Add('=================================')
    $r.Add(('Date      : {0:dd/MM/yyyy HH:mm} -> {1:dd/MM HH:mm} ({2}){3}' -f [datetime]$S.RunStart, $end, (Format-Duration ($end - [datetime]$S.RunStart).TotalSeconds),
            $(if ($S.Reprises) { " - reprise $($S.Reprises) fois après une interruption" } else { '' })))
    $r.Add("Profil    : $($S.Profil) ($($techList.Count) techniques Atomic)")
    if (Test-Path $ServiceExe) {
        $dll = Get-Item ($ServiceExe -replace '\.exe$', '.dll') -ErrorAction SilentlyContinue
        if ($dll) { $r.Add(('Rempart   : {0}, compilé le {1:dd/MM/yyyy HH:mm}' -f $dll.VersionInfo.FileVersion, $dll.LastWriteTime)) }
    }
    $drv = if (-not (Get-Service RempartDrv -ErrorAction SilentlyContinue)) { 'non installé' } elseif ((& fltmc.exe filters 2>$null) -match 'RempartDrv') { 'chargé' } else { 'installé mais non chargé' }
    $r.Add("Pilote    : $drv")
    $r.Add('')
    $r.Add('EN UN COUP D''OEIL')
    $r.Add('  Pare-feu ........... ' + $(if ($S.Fire) { $S.Fire.Text } elseif ($SansParefeu) { 'non demandé' } else { 'pas encore fait (série interrompue)' }))
    $r.Add('  Banc d''essai ....... ' + $(if ($S.LabSim) { $S.LabSim.Text } elseif ($SansLabSim) { 'non demandé' } else { 'pas encore fait (série interrompue)' }))

    $rows = @()
    $atomicDir = Get-ChildItem $S.Local -Directory -Filter 'atomic-*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($atomicDir -and (Test-Path (Join-Path $atomicDir.FullName 'bilan.xml'))) { try { $rows = @(Import-Clixml (Join-Path $atomicDir.FullName 'bilan.xml')) } catch { } }
    $missed = @()
    if ($rows.Count) {
        $ran = @($rows | Where-Object { $_.Level -ge 1 -or ($_.Level -eq 0 -and -not $_.PrereqFailed) })
        $seen = @($ran | Where-Object { $_.Level -ge 1 })
        $blocked = @($ran | Where-Object { $_.Level -ge 3 })
        $missed = @($rows | Where-Object { $_.Level -eq 0 -and -not $_.PrereqFailed })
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
        $r.Add('  Pas tourné : prérequis impossibles, test manuel, test passé par le lanceur, ou programme de test en échec : rien à conclure.')
    }
    elseif ($SansAtomic) { $r.Add('  Atomic Red Team .... non demandé') }
    elseif (-not (Test-Path (Join-Path $AtomicRoot 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'))) { $r.Add('  Atomic Red Team .... non testé (Atomic introuvable dans la VM)') }
    else { $r.Add('  Atomic Red Team .... aucun test terminé (série interrompue avant le premier)') }

    if ($missed.Count -or ($S.LabSim -and @($S.LabSim.Failed).Count) -or ($S.Fire -and $S.Fire.Ko)) {
        $r.Add('')
        $r.Add('À ANALYSER EN PRIORITÉ')
        if ($S.Fire -and $S.Fire.Ko) { $r.Add("  - Pare-feu : $($S.Fire.Ko) vérification(s) en échec (voir parefeu.txt)") }
        if ($S.LabSim) { foreach ($l in @($S.LabSim.Failed)) { if ($l) { $r.Add("  - Banc d'essai : $($l -replace '\s+', ' ')") } } }
        foreach ($m in $missed) { $r.Add("  - $($m.Tag) : $($m.Name) (le test a tourné, Rempart n'a rien signalé)") }
    }
    if (@($S.Warnings).Count) {
        $r.Add('')
        $r.Add('AVERTISSEMENTS')
        foreach ($w in @($S.Warnings)) { $r.Add("  - $w") }
    }
    $r.Add('')
    $r.Add('DÉTAILS')
    if ($S.Fire) { $r.Add('  Pare-feu      : parefeu.txt') }
    if ($S.LabSim -and $S.LabSim.Report) { $r.Add("  Banc d'essai  : $($S.LabSim.Report)") }
    if ($atomicDir) { $r.Add("  Atomic        : $($atomicDir.Name)\RAPPORT.txt (chaque test en détail, journaux de Rempart)") }
    $r.Add('  Déroulement   : journal.txt (et journal-garde.txt pour les relances automatiques)')
    $r | Set-Content -Path (Join-Path $S.Local 'RAPPORT-GLOBAL.txt') -Encoding UTF8
    Save-State
    Set-ResumeTask $false
    try { [void][RempartLab.ToutNative]::SetThreadExecutionState([uint32]'0x80000000') } catch { }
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
