<#
  Rempart - garde du lanceur Atomic (VM de test uniquement). Lancé par lancer-atomic.cmd.

  Il démarre le lanceur, puis surveille son « battement » (un petit fichier que le lanceur met à jour en continu) :
    - le lanceur ne donne plus signe de vie depuis 45 s  -> fenêtre « Passer au test suivant » ;
      sans réponse pendant 4 minutes, le garde le fait tout seul : une série ne reste jamais bloquée ;
    - le lanceur s'est arrêté sans prévenir               -> fenêtre « Reprendre la série » (automatique après 60 s).
  Dans les deux cas, la série reprend au test suivant, sans perdre les résultats déjà obtenus.
#>
param(
    [string]$Techniques = '',
    [string]$Tests = '',
    [int]$TimeoutSeconds = 90,
    [int]$SilenceMax = 45,          # secondes sans battement avant de proposer « Passer au test suivant »
    [int]$PassageAuto = 240,        # secondes sans battement avant de le faire tout seul
    [string]$Dossier = 'C:\RempartLab\resultats',
    [string]$ScriptLanceur = '',    # (essais du garde uniquement)
    [string]$ReponseAuto = '',      # (essais du garde uniquement) 'passer' : répond à la place de l'utilisateur
    [switch]$Enchaine,              # (tout-tester.ps1) série sans aucune question
    [string]$Sortie = '',           # (tout-tester.ps1) dossier où créer les résultats
    [string]$Partage = '',          # (tout-tester.ps1) copie des résultats (au lieu de S:\)
    [string]$Nom = '',              # (tout-tester.ps1) nom du dossier de résultats
    [string]$AtomicRoot = '',       # (essais sur l'hôte uniquement) faux module Atomic
    [string]$Reprise = '',          # (tout-tester.ps1) reprendre cette série au test suivant (après un redémarrage de la VM…)
    [int]$RepriseAuto = 60          # secondes avant de relancer seul un lanceur arrêté sans prévenir
)

$ErrorActionPreference = 'Continue'
try { $Host.UI.RawUI.WindowTitle = 'Rempart - garde du lanceur (laisse cette fenêtre ouverte)' } catch { }
if (-not $ScriptLanceur) { $ScriptLanceur = Join-Path $PSScriptRoot 'lancer-atomic.ps1' }
New-Item -ItemType Directory -Force $Dossier | Out-Null
$Battement = Join-Path $Dossier 'battement.txt'
$Journal = Join-Path $Dossier 'journal-garde.txt'
Remove-Item $Battement -Force -ErrorAction SilentlyContinue

function Write-Garde([string]$Text) {
    $line = '{0:dd/MM HH:mm:ss}  {1}' -f (Get-Date), $Text
    Write-Host $line
    try { Add-Content -Path $Journal -Value $line -Encoding UTF8 } catch { }
}

# Arrêt direct des processus et démarrages avec temps maximal (voir outils-labo.ps1).
. (Join-Path $PSScriptRoot 'outils-labo.ps1')
if (-not (Get-Command Start-LabProcess -ErrorAction SilentlyContinue)) {
    Write-Host "outils-labo.ps1 n'a pas pu être chargé (absent, ou bloqué par un antivirus) : le garde ne peut pas démarrer." -ForegroundColor Red
    Start-Sleep -Seconds 20
    exit 1
}

# Un clic dans une console la fige (mode « Sélection ») : désactivé.
try { [RempartLab.Proc]::DisableQuickEdit() } catch { }
$BlockedFlag = Join-Path $Dossier 'systeme-bloque.txt'

function Start-Lanceur([string]$Reprise) {
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$ScriptLanceur`"", '-TimeoutSeconds', $TimeoutSeconds,
        '-Battement', "`"$Battement`"")
    if ($Reprise) { $list += @('-Reprise', "`"$Reprise`"") }
    else {
        if ($Techniques) { $list += @('-Techniques', "`"$Techniques`"") }
        if ($Tests) { $list += @('-Tests', "`"$Tests`"") }
        if ($Enchaine) { $list += '-Enchaine' }
        if ($Sortie) { $list += @('-Sortie', "`"$Sortie`"") }
        if ($Partage) { $list += @('-Partage', "`"$Partage`"") }
        if ($Nom) { $list += @('-Nom', $Nom) }
    }
    if ($AtomicRoot) { $list += @('-AtomicRoot', "`"$AtomicRoot`"", '-SansElevation', '-SansFenetre') }
    try { $p = Start-LabProcess @{ FilePath = 'powershell.exe'; ArgumentList = $list } 60 }
    catch {
        # Windows ne démarre plus de programme : tout-tester.ps1 redémarrera la VM (la série reprendra au test suivant).
        Write-Garde "Lanceur impossible à démarrer : $($_.Exception.Message)"
        try { [IO.File]::WriteAllText($BlockedFlag, "$(Get-Date -Format o)`r`n$($_.Exception.Message)") } catch { }
        return $null
    }
    Write-Garde "Lanceur démarré (PID $($p.Id))$(if ($Reprise) { ' : reprise de la série' })."
    return $p
}

function Read-Battement {
    $h = @{}
    try {
        foreach ($l in [IO.File]::ReadAllLines($Battement, [Text.Encoding]::UTF8)) {
            $i = $l.IndexOf('=')
            if ($i -gt 0) { $h[$l.Substring(0, $i)] = $l.Substring($i + 1) }
        }
    }
    catch { }
    return $h
}

# Ferme un processus et ses enfants, directement (aucun programme lancé : marche même si Windows est saturé).
function Stop-Tree([int]$Id) { $null = Stop-LabTree $Id }

# Tous ses threads suspendus = quelqu'un (Rempart) l'a mis en pause.
function Test-Suspended([int]$Id) {
    try {
        $threads = @((Get-Process -Id $Id -ErrorAction Stop).Threads)
        return $threads.Count -gt 0 -and @($threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }).Count -eq 0
    }
    catch { return $false }
}

# ------------------------------------------------------------------ Fenêtre
$script:Form = $null
$script:Choice = ''
$script:NoWindow = $false

function New-Window {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $c = { param($hex) [System.Drawing.ColorTranslator]::FromHtml($hex) }
    $form = New-Object System.Windows.Forms.Form
    $form.FormBorderStyle = 'None'; $form.StartPosition = 'Manual'; $form.TopMost = $true; $form.ShowInTaskbar = $true
    $form.Text = 'Rempart - garde du lanceur'
    $form.BackColor = (& $c '#121823')
    $form.ClientSize = New-Object System.Drawing.Size(480, 176)
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Location = New-Object System.Drawing.Point(($area.Left + [int](($area.Width - 480) / 2)), ($area.Top + 24))
    $stripe = New-Object System.Windows.Forms.Panel
    $stripe.BackColor = (& $c '#FF6B6B'); $stripe.SetBounds(0, 0, 5, 176)
    $title = New-Object System.Windows.Forms.Label
    $title.Name = 'Titre'; $title.ForeColor = (& $c '#E8ECF3'); $title.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $title.AutoEllipsis = $true; $title.SetBounds(22, 14, 440, 24)
    $state = New-Object System.Windows.Forms.Label
    $state.Name = 'Etat'; $state.ForeColor = (& $c '#94A0B4'); $state.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $state.SetBounds(22, 42, 440, 66)
    $go = New-Object System.Windows.Forms.Button
    $go.Name = 'Oui'; $go.FlatStyle = 'Flat'; $go.FlatAppearance.BorderSize = 0
    $go.BackColor = (& $c '#2EE6A6'); $go.ForeColor = (& $c '#061018')
    $go.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold); $go.SetBounds(22, 118, 230, 42)
    $go.Add_Click({ $script:Choice = 'oui' })
    $no = New-Object System.Windows.Forms.Button
    $no.Name = 'Non'; $no.FlatStyle = 'Flat'; $no.FlatAppearance.BorderColor = (& $c '#2A3546')
    $no.BackColor = (& $c '#1A2230'); $no.ForeColor = (& $c '#E8ECF3')
    $no.Font = New-Object System.Drawing.Font('Segoe UI', 10); $no.SetBounds(264, 118, 194, 42)
    $no.Add_Click({ $script:Choice = 'non' })
    $form.Controls.AddRange(@($stripe, $title, $state, $go, $no))
    return $form
}

function Show-Window([string]$Title, [string]$Text, [string]$Yes, [string]$No) {
    if ($ReponseAuto -or $script:NoWindow) { return }
    try {
        if (-not $script:Form) { $script:Form = New-Window }
        $script:Form.Controls['Titre'].Text = $Title
        $script:Form.Controls['Etat'].Text = $Text
        $script:Form.Controls['Oui'].Text = $Yes
        $script:Form.Controls['Non'].Text = $No
        if (-not $script:Form.Visible) { $script:Form.Show(); $script:Form.Activate() }
        [System.Windows.Forms.Application]::DoEvents()
    }
    catch { $script:NoWindow = $true; Write-Garde "Fenêtre indisponible : $($_.Exception.Message)" }
}

function Hide-Window {
    if ($script:Form -and $script:Form.Visible) { try { $script:Form.Hide(); [System.Windows.Forms.Application]::DoEvents() } catch { } }
}

# ------------------------------------------------------------------ Surveillance
Write-Garde '=== Garde du lanceur : démarrage ==='
Remove-Item $BlockedFlag -Force -ErrorAction SilentlyContinue
$launcher = Start-Lanceur $Reprise
if (-not $launcher) { Write-Garde 'Arrêt du garde : Windows ne démarre plus de programme.'; exit 3 }
$lastPulse = ''
$silence = [Diagnostics.Stopwatch]::StartNew()
$declinedUntil = 0
$restarts = 0

while ($true) {
    Start-Sleep -Milliseconds 400
    $b = Read-Battement
    if ($b['utc'] -and $b['utc'] -ne $lastPulse) {
        $lastPulse = $b['utc']
        $silence.Restart()
        $declinedUntil = 0
        Hide-Window
    }

    if ($launcher.HasExited) {
        Hide-Window
        if (-not $lastPulse -or $b['etat'] -eq 'fini') { Write-Garde 'Lanceur terminé normalement.'; break }
        if ($b['etat'] -eq 'bloque' -or (Test-Path $BlockedFlag)) {
            Write-Garde 'Le lanceur signale que Windows ne démarre plus de programme : arrêt du garde (tout-tester redémarrera la VM).'
            exit 3
        }
        if ($restarts -ge 40) { Write-Garde 'Trop de relances : arrêt du garde.'; break }

        # Arrêt imprévu (fermé par Rempart, plantage, fenêtre fermée) : proposer de reprendre.
        Write-Garde "Le lanceur s'est arrêté sans prévenir pendant : $($b['titre']) ($($b['phase']))."
        $script:Choice = $ReponseAuto -replace 'passer', 'oui'
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while (-not $script:Choice -and $wait.Elapsed.TotalSeconds -lt $RepriseAuto) {
            Show-Window 'Le lanceur s''est arrêté' ("Pendant : $($b['titre']). Les résultats déjà obtenus sont gardés. " +
                "Reprise automatique dans $([int]($RepriseAuto - $wait.Elapsed.TotalSeconds)) s.") 'Reprendre la série' 'Arrêter là'
            Start-Sleep -Milliseconds 100
        }
        Hide-Window
        if ($script:Choice -eq 'non') {
            Write-Garde 'Série arrêtée à ta demande.'
            try { Set-Content -Path (Join-Path $Dossier 'arret-demande.txt') -Value (Get-Date -Format o) -Encoding ASCII } catch { }   # tout-tester ne relance pas
            break
        }
        $script:Choice = ''
        Stop-Tree ([int]('0' + $b['etape']))
        $restarts++
        $launcher = Start-Lanceur $b['sortie']
        if (-not $launcher) { Write-Garde 'Arrêt du garde : Windows ne démarre plus de programme.'; exit 3 }
        $silence.Restart()
        continue
    }

    if (-not $lastPulse -or $b['etat'] -eq 'fini') { continue }   # question du début ou série finie : rien à surveiller

    $quiet = [int]$silence.Elapsed.TotalSeconds
    if ($quiet -lt $SilenceMax) { continue }

    if ($quiet -ge $declinedUntil) {
        $cause = if (Test-Suspended $launcher.Id) { 'Rempart (ou Windows) l''a mis en pause.' } else { "Dernière action : $($b['phase'])." }
        $script:Choice = if ($ReponseAuto) { 'oui' } else { $script:Choice }
        Show-Window "Le lanceur ne répond plus depuis $quiet s" ("$($b['titre'])`r`n$cause Passage automatique dans " +
            "$([Math]::Max(0, $PassageAuto - $quiet)) s.") 'Passer au test suivant' 'Laisser continuer'
    }
    if ($script:Choice -eq 'non') {
        $script:Choice = ''
        Hide-Window
        $declinedUntil = $quiet + 120
        Write-Garde 'Tu as choisi de laisser continuer.'
    }
    elseif ($script:Choice -eq 'oui' -or $quiet -ge [Math]::Max($PassageAuto, $declinedUntil)) {
        Write-Garde "Lanceur figé depuis $quiet s ($($b['titre']) / $($b['phase'])) : fermeture et reprise au test suivant$(if ($script:Choice -ne 'oui') { ' (automatique)' })."
        $script:Choice = ''
        Hide-Window
        Stop-Tree ([int]('0' + $b['etape']))
        Stop-Tree $launcher.Id
        $null = $launcher.WaitForExit(10000)
        $restarts++
        $launcher = Start-Lanceur $b['sortie']
        if (-not $launcher) { Write-Garde 'Arrêt du garde : Windows ne démarre plus de programme.'; exit 3 }
        $silence.Restart()
        $declinedUntil = 0
    }
}
Hide-Window
