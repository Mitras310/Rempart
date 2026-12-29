<#
  Rempart - partie du labo automatique qui tourne DANS LA VM. Lancée par le PC (scripts\lab\labo-auto.ps1), jamais à la main.

  Elle dit où elle en est par VirtualBox (Send-LabState), sans réseau ni dossier partagé, et attend que le PC fasse ce qu'elle ne
  peut pas faire : accepter la demande de Windows, isoler la VM, couper Defender par sa fenêtre, ouvrir le dossier de sortie.
  Elle ne s'inscrit nulle part dans Windows : si la VM redémarre ou se fige, c'est le PC qui la relance (-Reprise).

  -Mode ESSAI : répétition, aucun téléchargement, seulement des programmes de Windows inoffensifs.
  -Mode VIRUS : les échantillons récents de MalwareBazaar, comme 0-telecharger-echantillons.cmd.
#>
param(
    [ValidateSet('ESSAI', 'VIRUS')][string]$Mode = 'ESSAI',
    [switch]$Longue,    # répétition seulement : aussi longue qu'un vrai test, avec une fausse panne au milieu
    [switch]$Suite,     # déjà en administrateur, depuis la copie locale du labo
    [switch]$Reprise    # après un redémarrage de la VM : le test seulement, là où il en était
)

$ErrorActionPreference = 'Stop'
$Lab = 'C:\RempartLab'
$Racine = Split-Path -Parent $PSScriptRoot
. (Join-Path $Racine 'outils-labo.ps1')
$Host.UI.RawUI.WindowTitle = "Rempart - labo automatique ($Mode)"
try { [RempartLab.Proc]::DisableQuickEdit(); [RempartLab.Proc]::KeepAwake($true) } catch { }

function Stop-Auto([string]$Message) {
    Write-Host $Message -ForegroundColor Red
    Send-LabState 'ECHEC' $Message
    exit 1
}
trap { Stop-Auto "$($_.Exception.Message) (ligne $($_.InvocationInfo.ScriptLineNumber))" }

$machine = ''
try { $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 30; $machine = "$($cs.Manufacturer) $($cs.Model)" } catch { }
if ($machine -notmatch 'innotek|VirtualBox') { Write-Host 'Ce script ne tourne que dans la VM.' -ForegroundColor Red; exit 9 }

# L'instantané garde une fenêtre de l'Explorateur ouverte sur d'anciens lanceurs : fermée, pour qu'aucune touche ne puisse tomber dessus.
if (-not $Reprise) { try { foreach ($w in @((New-Object -ComObject Shell.Application).Windows())) { $w.Quit() } } catch { } }

# Un script du labo, dans cette même fenêtre. Pendant qu'il tourne, la fenêtre « Maintenance de Rempart » est signalée au PC.
function Invoke-LabScript([string]$File, [string[]]$Options, [string]$What, [int]$Minutes) {
    $p = Start-Process powershell.exe -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $File) + $Options) -NoNewWindow -PassThru
    $null = $p.Handle
    $limit = (Get-Date).AddMinutes($Minutes)
    $asked = $false
    while (-not $p.WaitForExit(2000)) {
        $ask = @(Get-CimInstance Win32_Process -Filter "Name='Rempart.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*--maintenance*' })
        $open = [bool]@($ask | Where-Object { (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue).MainWindowHandle -ne 0 })
        if ($open -and -not $asked) { Send-LabState 'MAINTENANCE' 'Rempart demande la permission de s''arrêter pour se mettre à jour'; $asked = $true }
        elseif (-not $open -and $asked) { Send-LabState 'TRAVAIL' "$What : accord donné, ça continue"; $asked = $false }
        if ((Get-Date) -gt $limit) { try { $p.Kill() } catch { }; return -1 }
    }
    return $p.ExitCode
}

# Dernier signe de vie du test : ce que le test lui-même écrit. Ni « restes » ni « faux-internet.tsv », que d'autres programmes du banc
# remplissent même quand le test est figé. (« Get-ChildItem dossier-* -Recurse -File » ne trouve rien : le 29/12, tout test de plus de
# 12 minutes était fermé pour rien.)
function Get-LastSign {
    return Get-ChildItem "$Lab\resultats" -Directory -Filter 'vrais-virus-*' -ErrorAction SilentlyContinue |
        ForEach-Object { Get-ChildItem $_.FullName -File -ErrorAction SilentlyContinue; Get-ChildItem (Join-Path $_.FullName 'details') -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.Name -notlike 'faux-internet*' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

# Le test : relancé là où il en était s'il se ferme ou se fige (vrais-virus.ps1 reprend tout seul une série inachevée).
function Start-LabTest {
    $options = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$Lab\vrais-virus.ps1", '-FauxInternet', '-Auto')
    if ($Mode -eq 'ESSAI') { $options += @('-Archive', "$Lab\essai-inoffensif.zip", '-Duree', $(if ($Longue) { '240' } else { '8' }), '-AttenteArrivee', '10') }
    $panne = $Mode -eq 'ESSAI' -and $Longue -and -not $Reprise
    for ($try = 1; $try -le 4; $try++) {
        if ($try -gt 1) { Send-LabState 'TEST' "le test s'était arrêté : relancé là où il en était (essai $try)" }
        $p = Start-Process powershell.exe -ArgumentList $options -PassThru
        $null = $p.Handle
        $last = Get-Date
        $began = Get-Date
        while (-not $p.WaitForExit(5000)) {
            $file = Get-LastSign
            if ($file -and $file.LastWriteTime -gt $last) { $last = $file.LastWriteTime }
            $faux = $panne -and $try -eq 1 -and ((Get-Date) - $began).TotalMinutes -ge 6   # la fausse panne de la longue répétition
            if ($faux -or ((Get-Date) - $last).TotalMinutes -ge 12) {
                Send-LabState 'TEST' $(if ($faux) { 'fausse panne de la répétition : je ferme le test et je le reprends' } else { 'plus rien depuis 12 minutes : je ferme le test et je le reprends' })
                try { $p.Kill(); $null = $p.WaitForExit(5000) } catch { }
                # Ses programmes du banc (faux Internet, relevé des restes) lui survivraient et empêcheraient les suivants de démarrer.
                Get-Process 'Rempart.LabSim*' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                break
            }
        }
        $done = Get-ChildItem "$Lab\resultats\vrais-virus-*\etat.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($done) {
            try { if ((Get-Content $done.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).Exporte) { return } } catch { }
        }
        elseif ($p.HasExited -and $p.ExitCode -in 2, 3, 4, 5) { Stop-Auto "le test refuse de démarrer (code $($p.ExitCode))" }
        Start-Sleep -Seconds 5
    }
    Stop-Auto 'le test s''est arrêté quatre fois'
}

# Où est l'interrupteur « Protection en temps réel » dans la page de Defender ? Lecture seule : c'est le PC qui clique dessus.
# « COUPE » : l'interrupteur est déjà sur Désactivé, un clic de plus le rallumerait.
function Find-DefenderSwitch {
    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase
        $ae = [Windows.Automation.AutomationElement]
        $toggles = New-Object Windows.Automation.PropertyCondition($ae::IsTogglePatternAvailableProperty, $true)
        $windows = $ae::RootElement.FindAll('Children', [Windows.Automation.Condition]::TrueCondition)
        foreach ($w in @($windows | Where-Object { $_.Current.Name -match 'curit|Security' })) {
            foreach ($t in $w.FindAll('Descendants', $toggles)) {
                if ($t.Current.Name -notmatch 'temps r|real-time') { continue }
                if ($t.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -eq [Windows.Automation.ToggleState]::Off) { return 'COUPE' }
                $r = $t.Current.BoundingRectangle
                if ($r.Width -gt 0) { return ('{0},{1}' -f [int]($r.X + [Math]::Min(20, $r.Width / 2)), [int]($r.Y + $r.Height / 2)) }
            }
        }
    }
    catch { }
    return ''
}

# Defender : sa page est ouverte et lue ici, le PC y clique comme une personne.
function Wait-DefenderOff {
    $limit = (Get-Date).AddMinutes(10)
    while ((Get-DefenderState).RealTime) {
        if ((Get-Date) -gt $limit) { Stop-Auto 'la protection en temps réel de Defender est restée allumée' }
        # Une page restée ouverte d'un essai précédent peut être figée (toute bleue, vu le 30/12) : la commande ne la rouvrirait pas.
        Get-Process SecHealthUI -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Send-LabState 'DEFENDER-A-OUVRIR' 'le PC peut ouvrir la page de Defender'
        $where = ''
        for ($i = 0; $i -lt 20 -and -not $where; $i++) { Start-Sleep -Seconds 2; $where = Find-DefenderSwitch }
        if (-not $where) { continue }
        if ($where -eq 'COUPE') { Send-LabState 'TRAVAIL' 'interrupteur déjà coupé, Defender finit de s''arrêter' }
        else { Send-LabState 'DEFENDER-OUVERT' "page de Defender ouverte, interrupteur en ($where)" }
        # Juste après un démarrage, Defender met parfois plus de 25 secondes à s'arrêter (vu le 29/12).
        # Et le PC attend de voir la demande d'autorisation avant d'y répondre : 100 secondes au plus de son côté.
        for ($i = 0; $i -lt 110 -and (Get-DefenderState).RealTime; $i++) { Start-Sleep -Seconds 1 }
    }
    Send-LabState 'DEFENDER-COUPE' 'Defender coupé dans la VM'
    Get-Process SecHealthUI -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

# Une seule partie automatique à la fois : la VM est parfois lente à réagir, et le PC retape alors sa commande.
$alone = $false
$only = New-Object Threading.Mutex($true, "Global\RempartLaboAuto-$([bool]$Suite)", [ref]$alone)
if (-not $alone) { exit 0 }

# ------------------------------------------------------------------ 1. Sans droits particuliers : copie du labo, puis demande à Windows
if (-not $Suite) {
    if (-not $Reprise) {
        Send-LabState 'TRAVAIL' 'labo trouvé, copie en cours'
        robocopy $Racine $Lab /MIR /XD resultats vv-lot vv-stock /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { Stop-Auto "copie du labo impossible (robocopy $LASTEXITCODE)" }
    }
    $options = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$Lab\AUTO\auto-vm.ps1", '-Mode', $Mode, '-Suite')
    if ($Reprise) { $options += '-Reprise' }
    if ($Longue) { $options += '-Longue' }
    for ($try = 1; $try -le 3; $try++) {
        Send-LabState 'AUTORISATION' 'Windows demande l''autorisation'
        try { Start-Process powershell.exe -Verb RunAs -ArgumentList $options; exit 0 } catch { Start-Sleep -Seconds 2 }   # refusée ou expirée : on redemande
    }
    Stop-Auto 'Windows n''a pas donné son autorisation'
}

if ($Reprise) {
    Wait-DefenderOff
    Send-LabState 'TEST' 'reprise du test là où il en était'
    Start-LabTest
    exit 0
}

# ------------------------------------------------------------------ 2. Installation du dernier Rempart
Send-LabState 'TRAVAIL' "autorisation donnée ; installation du Rempart du $("$(Get-Content (Join-Path $Lab 'paquet.txt') -TotalCount 1)".Trim())"
$code = -1
for ($try = 1; $try -le 2 -and $code -ne 0; $try++) {
    if ($try -gt 1) { Send-LabState 'TRAVAIL' "installation à refaire (code $code)" }
    $code = Invoke-LabScript "$Lab\SANS-PILOTE\setup-lab-sans-pilote.ps1" @('-Copie', '-Auto') 'Installation' 12
}
if ($code -ne 0) { Stop-Auto "l'installation de Rempart n'a pas marché (code $code) : $(Get-Content "$Lab\AUTO\raison.txt" -Raw -ErrorAction SilentlyContinue)" }
Send-LabState 'TRAVAIL' "Rempart $((Get-Item "$env:ProgramFiles\Rempart\Rempart.Service.exe").VersionInfo.ProductVersion) installé et contrôlé"

# ------------------------------------------------------------------ 3. Le lot
$hasKey = Test-Path (Join-Path $env:LOCALAPPDATA 'RempartLab\abusech-key.bin')
if ($Mode -eq 'VIRUS') {
    if (-not $hasKey) { Send-LabState 'CLE' 'ta clé MalwareBazaar n''est pas dans l''instantané : colle-la dans la fenêtre de la VM' }
    else { Send-LabState 'TRAVAIL' 'préparation du lot (échantillons rangés masqués, rien n''est ouvert)' }
    $lot = "$Lab\vv-lot\lot.tsv"
    # Lot ciblé (prepare-lab.ps1 -Cible) : ces virus-là, déjà connus, pour vérifier des corrections. Sinon un lot neuf.
    $cible = "$Lab\VRAIS-VIRUS\lot-cible.tsv"
    $choix = @('--exclure', "$Lab\VRAIS-VIRUS\deja-testes.txt")
    $voulu, $minimum = 40, 10
    if (Test-Path $cible) { $choix = @('--meme-lot', $cible); $voulu = @(Import-Csv $cible -Delimiter "`t" -Encoding UTF8).Count; $minimum = 1 }
    # L'instantané peut contenir un ancien lot : sans cela, un téléchargement raté le ferait repasser pour un lot neuf.
    foreach ($ancien in $lot, "$Lab\vv-lot\resume-lot.txt") { if (Test-Path $ancien) { Remove-Item $ancien -Force } }
    $count = 0
    for ($try = 1; $try -le 3 -and $count -lt $voulu; $try++) {
        if ($try -gt 1) { Send-LabState 'TRAVAIL' "seulement $count échantillons : nouvel essai ($try)"; Start-Sleep -Seconds 45 }
        & "$Lab\LabSim\Rempart.LabSim.exe" vv-telecharger "$Lab\vv-lot" @choix | Out-Host
        if ($LASTEXITCODE -eq 6) { Send-LabState 'CLE' 'MalwareBazaar refuse la clé gardée : colles-en une neuve dans la fenêtre de la VM' }
        $count = if (Test-Path $lot) { @(Import-Csv $lot -Delimiter "`t" -Encoding UTF8).Count } else { 0 }
    }
    if ($count -lt $minimum) { Stop-Auto "le lot n'a pas pu être préparé ($count échantillons)" }
    Send-LabState 'TRAVAIL' "$count échantillons prêts"
}
else {
    # Une répétition se fait sans aucun virus : un ancien lot gardé par l'instantané est retiré de la VM.
    foreach ($ancien in "$Lab\vv-lot", "$Lab\vv-stock") { if (Test-Path $ancien) { Remove-Item $ancien -Recurse -Force } }
    $tmp = "$Lab\essai-inoffensif"
    New-Item -ItemType Directory -Force $tmp | Out-Null
    foreach ($name in 'hostname.exe', 'where.exe', 'whoami.exe') { Copy-Item "$env:SystemRoot\System32\$name" $tmp -Force }
    Set-Content "$tmp\bonjour.bat" '@echo repetition sans virus' -Encoding ASCII
    # Les antivirus lisent encore ces fichiers tout neufs : occupés, on attend un peu et on recommence.
    for ($try = 1; $try -le 10; $try++) {
        try { Compress-Archive -Path "$tmp\*" -DestinationPath "$tmp.zip" -Force -ErrorAction Stop; break }
        catch { if ($try -eq 10) { throw }; Start-Sleep -Seconds 3 }
    }
    Send-LabState 'TRAVAIL' "lot inoffensif prêt ; clé MalwareBazaar gardée dans l'instantané : $(if ($hasKey) { 'oui' } else { 'non' })"
}

# Message du pare-feu de Windows sur Rempart.LabSim : la réponse « Annuler » est enregistrée d'avance (il reste bloqué, rien n'est ouvert).
$rule = 'Rempart labo (bloque)'
if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $rule -Direction Inbound -Program "$Lab\LabSim\Rempart.LabSim.exe" -Action Block -Profile Any | Out-Null
}

# ------------------------------------------------------------------ 4. Le PC isole la VM
Set-Location 'C:\'
Send-LabState 'PRET-A-ISOLER' 'prêt : le PC peut isoler la VM'
$limit = (Get-Date).AddMinutes(10)
while ((Get-LabOrder) -ne 'ISOLE') {
    if ((Get-Date) -gt $limit) { Stop-Auto 'le PC n''a pas isolé la VM' }
    Start-Sleep -Seconds 2
}

# ------------------------------------------------------------------ 5. Defender
Wait-DefenderOff

# ------------------------------------------------------------------ 6. Dernier contrôle (isolement, Rempart, faux Internet), puis le test
$options = @('-FauxInternet', '-VerifSeule', '-Auto')
if ($Mode -eq 'ESSAI') { $options += @('-Archive', "$Lab\essai-inoffensif.zip") }
$code = -1
for ($try = 1; $try -le 3 -and $code -ne 0; $try++) {
    if ($try -gt 1) { Send-LabState 'TRAVAIL' "contrôle à refaire (code $code), essai $try"; Start-Sleep -Seconds 20 }
    $code = Invoke-LabScript "$Lab\vrais-virus.ps1" $options 'Contrôle' 8
}
if ($code -ne 0) { Stop-Auto "la VM n'est pas prête pour le test (code $code)" }
Send-LabState 'TEST' 'tout est prêt, le test commence'
Start-LabTest
Send-LabState 'FINI' 'résultats copiés'
