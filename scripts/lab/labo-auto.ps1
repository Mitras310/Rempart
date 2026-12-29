<#
  Rempart - test de la VM SANS PERSONNE devant l'écran. À lancer sur le PC (jamais dans la VM).

  Déroulement (la méthode habituelle de l'utilisateur, faite par le script) :
    1. la VM repart de son dernier instantané et démarre ;
    2. le dernier labo est installé (dossier partagé R:), puis le lot est préparé ;
    3. VM EN MARCHE, elle est isolée : dossiers partagés enlevés, réseau coupé, presse-papiers coupé ;
    4. la protection en temps réel de Defender est coupée DANS LA VM, par sa propre fenêtre, avec de vraies touches ;
    5. le test tourne ; une image de l'écran est gardée chaque minute, pour comprendre un plantage ;
    6. un dossier neuf et vide est ouvert quelques instants pour sortir les résultats (du texte seulement) ;
    7. la VM est éteinte et restaurée à son instantané.

  Face à un imprévu :
    - préparation ratée (aucun virus lancé) : la VM est restaurée et tout recommence, une fois ;
    - VM redémarrée, éteinte ou figée pendant le test : relancée, isolement revérifié, et le test reprend là où il en était (3 fois au plus) ;
    - sinon : arrêt propre, une image de l'écran, et la VM reste telle quelle.

  Règles :
    - il ne crée JAMAIS d'instantané ;
    - il ne restaure la VM à la fin que si les résultats sont bien arrivés sur le PC ;
    - il refuse de démarrer si la VM est ouverte, ou si elle a changé depuis l'instantané (des résultats y sont peut-être) ;
    - sans -VraisVirus, c'est une RÉPÉTITION : aucun téléchargement, seulement des programmes inoffensifs.

  Lancement : E:\RempartLab\LANCER-LE-TEST.cmd (vrais virus) ou E:\RempartLab\REPETITION-SANS-VIRUS.cmd
#>
param(
    [switch]$VraisVirus,
    [string]$Vm = 'Rempart-Test',
    [string]$Labo = 'E:\RempartLab',
    [switch]$SansPause      # lancé sans personne : ne pas attendre une touche à la fin
)

$ErrorActionPreference = 'Stop'
$VBox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$Paquet = Join-Path $Labo 'to-vm'
$Sortie = Join-Path $Labo 'sortie-vrais-virus'
$mode = if ($VraisVirus) { 'VIRUS' } else { 'ESSAI' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Dossier = Join-Path $Labo "auto\$stamp-$($mode.ToLowerInvariant())"
$Arrivee = Join-Path $Dossier 'arrivee'
$Ecrans = Join-Path $Dossier 'ecrans'
$Journal = Join-Path $Dossier 'journal.txt'

# ------------------------------------------------------------------ Outils
function Write-Step([string]$Text, [string]$Color = 'Gray') {
    Write-Host ('{0:HH:mm:ss}  {1}' -f (Get-Date), $Text) -ForegroundColor $Color
    if (Test-Path $Dossier) { Add-Content -LiteralPath $Journal -Value ('{0:HH:mm:ss}  {1}' -f (Get-Date), $Text) -Encoding UTF8 }
}

# Une commande de VirtualBox. Son message d'erreur est gardé (stderr n'est pas une exception ici).
function Invoke-VBox([string[]]$Arguments, [switch]$Tolerant) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $out = @(& $VBox @Arguments 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0 -and -not $Tolerant) { throw "VirtualBox refuse « $($Arguments -join ' ') » : $($out -join ' ')" }
    return $out
}

function Get-VmInfo {
    $info = @{ Partages = @() }
    foreach ($line in (Invoke-VBox @('showvminfo', $Vm, '--machinereadable'))) {
        if ($line -notmatch '^"?([^"=]+)"?="?(.*?)"?$') { continue }
        $name = $Matches[1]; $value = $Matches[2]
        $info[$name] = $value
        if ($name -like 'SharedFolderName*') { $info.Partages += $value }
    }
    return $info
}

function Save-Screen([string]$Name) {
    $file = Join-Path $Ecrans ('{0:HHmmss}-{1}.png' -f (Get-Date), $Name)
    $null = Invoke-VBox @('controlvm', $Vm, 'screenshotpng', $file) -Tolerant
    return $file
}

# Verrou partagé sur la VM en marche : ce que fait la fenêtre de VirtualBox elle-même (enlever un dossier permanent, cliquer).
function Use-VmSession([scriptblock]$Action) {
    $box = New-Object -ComObject VirtualBox.VirtualBox
    $session = New-Object -ComObject VirtualBox.Session
    $box.FindMachine($Vm).LockMachine($session, 1)
    try { & $Action $session } finally { $session.UnlockMachine() }
}

function Send-Scan([string[]]$Codes) { $null = Invoke-VBox (@('controlvm', $Vm, 'keyboardputscancode') + $Codes) }
function Send-Enter { Send-Scan @('1c', '9c') }

# Un texte tapé par Alt + code du pavé numérique : le même quel que soit le clavier choisi dans la VM.
function Get-TextScan([string]$Text) {
    $pad = @('52', '4f', '50', '51', '4b', '4c', '4d', '47', '48', '49')
    $codes = New-Object System.Collections.Generic.List[string]
    foreach ($char in $Text.ToCharArray()) {
        $codes.Add('38')
        foreach ($digit in ([string][int]$char).ToCharArray()) {
            $down = $pad[[int][string]$digit]
            $codes.Add($down); $codes.Add(('{0:x2}' -f ([Convert]::ToInt32($down, 16) + 0x80)))
        }
        $codes.Add('b8')
    }
    return $codes.ToArray()
}

function Send-Text([string]$Text) {
    for ($i = 0; $i -lt $Text.Length; $i += 4) {
        Send-Scan (Get-TextScan $Text.Substring($i, [Math]::Min(4, $Text.Length - $i)))
        Start-Sleep -Milliseconds 120
    }
}

# « Oui » à la demande d'autorisation de Windows (Alt + O, le raccourci affiché par la fenêtre en français).
function Send-Yes { Send-Scan @('38', '18', '98', 'b8') }

# Un clic dans la fenêtre de la VM, à l'endroit donné (points de l'écran de la VM).
function Send-Click([int]$X, [int]$Y) {
    Use-VmSession {
        param($session)
        $mouse = $session.Console.Mouse
        foreach ($button in 0, 1, 0) { $mouse.PutMouseEventAbsolute($X + 1, $Y + 1, 0, 0, $button); Start-Sleep -Milliseconds 150 }
    }
}

# Ce que dit la VM : « numéro|étape|texte ». Passe par VirtualBox, sans réseau ni dossier partagé.
# Pendant le test, un virus peut écrire ici n'importe quoi : ce n'est que du texte à afficher, il n'ouvre ni n'accepte rien.
function Get-GuestState {
    $raw = "$(@(Invoke-VBox @('guestproperty', 'get', $Vm, '/RempartLab/Etat') -Tolerant)[0])"
    if ($raw -notmatch '^Value: (\d{1,19})\|([A-Z-]{1,20})\|(.{0,300})') { return $null }
    return [pscustomobject]@{ N = $Matches[1]; Etape = $Matches[2]; Texte = ($Matches[3] -replace '\p{C}', ' ') }
}
function Set-GuestOrder([string]$Order) { $null = Invoke-VBox @('guestproperty', 'set', $Vm, '/RempartLab/Ordre', $Order) }

# Ce qui relie encore la VM au PC ou à Internet (vide = isolée).
function Get-Openings {
    $now = Get-VmInfo
    $open = @()
    if ($now.Partages.Count) { $open += "dossiers partagés ($($now.Partages -join ', '))" }
    foreach ($n in 1..8) { if ($now["nic$n"] -and $now["nic$n"] -notin 'none', 'null') { $open += "carte réseau $n ($($now["nic$n"]))" } }
    if ($now.clipboard -ne 'disabled') { $open += 'presse-papiers' }
    if ($now.draganddrop -ne 'disabled') { $open += 'glisser-déposer' }
    return $open
}

# Windows + R dans la VM, puis la commande. Réussi quand le labo de la VM donne de ses nouvelles.
function Start-GuestScript([string]$Command) {
    $before = Get-GuestState
    for ($try = 1; $try -le 4; $try++) {
        Send-Scan @('01', '81'); Start-Sleep -Milliseconds 500
        Send-Scan @('e0', '5b', '13', '93', 'e0', 'db'); Start-Sleep -Seconds 3
        Send-Text $Command
        Start-Sleep -Milliseconds 500
        $null = Save-Screen "commande$try"
        Send-Enter
        for ($i = 0; $i -lt 25; $i++) {
            Start-Sleep -Seconds 1
            $s = Get-GuestState
            if ($s -and (-not $before -or $s.N -ne $before.N)) { return }
        }
        Write-Step "La VM n'a pas réagi, nouvel essai ($try)…" 'Yellow'
    }
    throw 'le labo ne répond pas dans la VM'
}

# La VM s'est éteinte, a redémarré ou s'est figée pendant le test : on repart, toujours isolée, là où le test en était.
$script:Repairs = 0
$script:AnswerUntil = [datetime]::MinValue
function Restart-GuestTest([string]$Why, [switch]$Reset) {
    $script:Repairs++
    if ($script:Repairs -gt 3) { throw "$Why, et trois reprises n'ont pas suffi" }
    Write-Step "$Why : je relance le test là où il en était (reprise $script:Repairs sur 3)…" 'Yellow'
    $null = Save-Screen "avant-reprise$script:Repairs"
    $open = @(Get-Openings)
    if ($open.Count) { throw "la VM n'est plus isolée ($($open -join ' ; ')), je ne relance rien" }
    if ((Get-VmInfo).VMState -ne 'running') { $null = Invoke-VBox @('startvm', $Vm, '--type', 'gui') }
    elseif ($Reset) { $null = Invoke-VBox @('controlvm', $Vm, 'reset') }
    Start-Sleep -Seconds 20
    $began = Get-Date
    while ("$((Get-VmInfo).GuestAdditionsRunLevel)" -ne '3') {
        $waited = ((Get-Date) - $began).TotalMinutes
        if ($waited -ge 8) { $null = Save-Screen 'pas-de-session'; throw 'Windows ne revient pas sur le bureau après son redémarrage' }
        if ($waited -ge 1.5) { Send-Enter }   # écran d'accueil d'un compte sans mot de passe
        Start-Sleep -Seconds 10
    }
    Start-Sleep -Seconds 40
    $script:AnswerUntil = (Get-Date).AddMinutes(4)
    Start-GuestScript "cmd /c C:\RempartLab\AUTO\$mode.cmd -Reprise"
}

$script:TakenOver = $false
$script:LastN = ''
$script:LastChange = Get-Date
$script:LastScreen = Get-Date

# Attend une des étapes voulues. Réagit en route : autorisation de Windows et maintenance de Rempart (jamais pendant le test, où
# un virus pourrait les imiter), et, avec -Test, VM éteinte, redémarrée ou figée.
function Wait-Guest([string[]]$Wanted, [int]$SilenceMinutes, [string]$What, [switch]$Test) {
    $script:LastChange = Get-Date
    $answered = [datetime]::MinValue
    $answers = 0
    $down = 0
    while ($true) {
        $s = Get-GuestState
        if ($s -and $s.N -ne $script:LastN) {
            $script:LastN = $s.N
            $script:LastChange = Get-Date
            $answered = [datetime]::MinValue
            Write-Step "VM : $($s.Texte)" $(if ($s.Etape -eq 'CLE') { 'Yellow' } else { 'White' })
            if ($s.Etape -eq 'CLE') { try { [Console]::Beep(880, 400) } catch { } }
        }
        if ($s -and $s.Etape -in $Wanted) { return $s }
        if ($s -and $s.Etape -eq 'ECHEC') { $null = Save-Screen 'echec'; throw "la VM signale : $($s.Texte)" }
        $mayAnswer = -not $Test -or (Get-Date) -lt $script:AnswerUntil
        if ($s -and $mayAnswer -and $s.Etape -in 'AUTORISATION', 'MAINTENANCE' -and ((Get-Date) - $answered).TotalSeconds -ge 8) {
            Start-Sleep -Seconds 3
            $null = Save-Screen $s.Etape.ToLowerInvariant()
            # Deux façons d'accepter la demande de Windows, à tour de rôle : Alt + O (« Oui »), ou flèche gauche puis Entrée.
            if ($s.Etape -eq 'MAINTENANCE') { Send-Enter } elseif ($answers % 2 -eq 0) { Send-Yes } else { Send-Scan @('e0', '4b', 'e0', 'cb', '1c', '9c') }
            $answers++
            $answered = Get-Date
        }
        if (((Get-Date) - $script:LastScreen).TotalSeconds -ge 60) { $null = Save-Screen 'minute'; $script:LastScreen = Get-Date }

        $info = Get-VmInfo
        $why = ''
        if ($info.VMState -eq 'paused') { $null = Invoke-VBox @('controlvm', $Vm, 'resume') -Tolerant; Write-Step 'La VM était en pause : je la remets en marche.' 'Yellow' }
        elseif ($info.VMState -in 'saved', 'saving', 'restoring') {
            $script:TakenOver = $true
            throw "$What : quelqu'un a fermé ou restauré la VM, je lui laisse la main"
        }
        elseif ($info.VMState -ne 'running') { $why = 'la VM s''est éteinte' }
        elseif ("$($info.GuestAdditionsRunLevel)" -ne '3') { $down++; if ($down -ge 3) { $why = 'Windows a redémarré dans la VM' } }
        else { $down = 0 }
        $silent = ((Get-Date) - $script:LastChange).TotalMinutes -ge $SilenceMinutes
        if (-not $why -and $silent) { $null = Save-Screen 'silence'; $why = "plus de nouvelles de la VM depuis $SilenceMinutes minutes" }
        if ($why) {
            if (-not $Test) { throw "$What : $why" }
            Restart-GuestTest $why -Reset:$silent
            $script:LastChange = Get-Date
            $down = 0
        }
        Start-Sleep -Seconds 2
    }
}

# Retour à l'instantané. Jamais de nouvel instantané.
function Restore-Vm {
    if ((Get-VmInfo).VMState -in 'running', 'paused') { $null = Invoke-VBox @('controlvm', $Vm, 'poweroff') }
    $limit = (Get-Date).AddMinutes(3)
    while ($true) {
        Start-Sleep -Seconds 3
        $null = Invoke-VBox @('snapshot', $Vm, 'restorecurrent') -Tolerant
        $end = Get-VmInfo
        if ($end.VMState -eq 'saved') { break }
        if ((Get-Date) -gt $limit) { throw 'la VM n''a pas pu être restaurée' }
    }
    if ($end.CurrentSnapshotUUID -ne $snapshotId) { throw 'l''instantané de la VM n''est plus le même qu''au départ' }
}

# ------------------------------------------------------------------ Fin de la fenêtre
function Exit-Labo([int]$Code) {
    try { [RempartLabo.Veille]::SetThreadExecutionState([uint32]2147483648) | Out-Null } catch { }
    if (-not $SansPause) { Write-Host ''; Read-Host 'Entrée pour fermer' | Out-Null }
    exit $Code
}

# ================================================================== 0. Vérifications, sans rien toucher
$Host.UI.RawUI.WindowTitle = "Rempart - labo automatique ($mode)"
Write-Host ''
Write-Host $(if ($VraisVirus) { '   REMPART - TEST SUR DE VRAIS VIRUS, automatique' } else { '   REMPART - RÉPÉTITION, sans aucun virus' }) -ForegroundColor Green
Write-Host ''
$refus = $null
$etat = $null
if (-not (Test-Path $VBox)) { $refus = 'VirtualBox est introuvable.' }
elseif (-not (Test-Path (Join-Path $Paquet "AUTO\$mode.cmd"))) { $refus = "Le paquet du labo n'a pas la partie automatique : relance scripts\prepare-lab.ps1." }
else {
    $etat = Get-VmInfo
    if ($etat.VMState -in 'running', 'paused', 'restoring', 'starting', 'stopping') { $refus = 'La VM est ouverte : quelqu''un s''en sert. Rien n''a été touché.' }
    elseif (-not $etat.CurrentSnapshotName) { $refus = 'La VM n''a aucun instantané : je ne peux pas repartir proprement.' }
    elseif ((New-Object -ComObject VirtualBox.VirtualBox).FindMachine($Vm).CurrentStateModified) {
        $refus = "La VM a changé depuis son instantané (état « $($etat.VMState) ») : des résultats y sont peut-être encore. " +
            'Dans VirtualBox, restaure ton instantané si tu n''en as plus besoin, puis relance.'
    }
    elseif ((Get-PSDrive (Split-Path $Labo -Qualifier).TrimEnd(':')).Free -lt 15GB) { $refus = 'Il reste moins de 15 Go sur le disque du labo.' }
}
if ($refus) { Write-Host "   $refus" -ForegroundColor Red; Exit-Labo 2 }

New-Item -ItemType Directory -Force $Arrivee, $Ecrans, $Sortie | Out-Null
$snapshot = $etat.CurrentSnapshotName
$snapshotId = $etat.CurrentSnapshotUUID
Write-Step "Instantané : « $snapshot ». Paquet du $("$(Get-Content (Join-Path $Paquet 'paquet.txt') -TotalCount 1)".Trim()). Suivi dans $Dossier"
try {
    Add-Type -Namespace RempartLabo -Name Veille -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
    [RempartLabo.Veille]::SetThreadExecutionState([uint32]2147483649) | Out-Null   # le PC ne se met pas en veille pendant le test
} catch { }

$testing = $false

# Étapes 1 à 4 : aucun virus n'est encore lancé, donc tout peut être recommencé sans rien perdre.
function Invoke-Preparation {
    # ------------------------------------------------------------------ 1. Démarrage
    Write-Step 'Démarrage de la VM à son instantané…' 'Cyan'
    foreach ($p in 'Etat', 'Ordre') { $null = Invoke-VBox @('guestproperty', 'delete', $Vm, "/RempartLab/$p") -Tolerant }
    $null = Invoke-VBox @('startvm', $Vm, '--type', 'gui')
    $limit = (Get-Date).AddMinutes(5)
    while ((Get-VmInfo).VMState -ne 'running') {
        if ((Get-Date) -gt $limit) { throw 'la VM ne démarre pas' }
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 25   # Windows reprend ses esprits : heure, réseau, dossiers partagés

    # ------------------------------------------------------------------ 2. Labo et lot
    Write-Step 'Lancement du labo dans la VM (Windows + R)…' 'Cyan'
    Start-GuestScript "cmd /c R:\AUTO\$mode.cmd"
    $null = Wait-Guest @('PRET-A-ISOLER') 20 'Installation et préparation du lot'

    # ------------------------------------------------------------------ 3. Isolement, VM en marche
    Write-Step 'Isolement : dossiers partagés, réseau, presse-papiers…' 'Cyan'
    $null = Invoke-VBox @('controlvm', $Vm, 'clipboard', 'mode', 'disabled')
    $null = Invoke-VBox @('controlvm', $Vm, 'draganddrop', 'disabled')
    foreach ($n in 1..8) { if ($etat["nic$n"] -and $etat["nic$n"] -ne 'none') { $null = Invoke-VBox @('controlvm', $Vm, "nic$n", 'null') } }
    Use-VmSession {
        param($session)
        foreach ($name in @($session.Machine.SharedFolders | ForEach-Object { $_.Name })) { $session.Machine.RemoveSharedFolder($name) }
        foreach ($name in @($session.Console.SharedFolders | ForEach-Object { $_.Name })) { $session.Console.RemoveSharedFolder($name) }
        $session.Machine.SaveSettings()
    }
    Start-Sleep -Seconds 3
    $open = @(Get-Openings)
    if ($open.Count) { throw "VM pas isolée : $($open -join ' ; ')" }
    Write-Step 'VM isolée : aucun dossier partagé, aucun réseau, presse-papiers coupé.' 'Green'
    Set-GuestOrder 'ISOLE'

    # ------------------------------------------------------------------ 4. Defender, dans la VM seulement, par sa fenêtre
    $handled = ''
    $limit = (Get-Date).AddMinutes(8)
    while ($true) {
        if ((Get-Date) -gt $limit) { throw 'Defender est resté allumé dans la VM' }
        $s = Wait-Guest @('DEFENDER-OUVERT', 'DEFENDER-COUPE') 5 'Page de Defender'
        if ($s.Etape -eq 'DEFENDER-COUPE') { break }
        if ($s.N -ne $handled) {
            $handled = $s.N
            $null = Save-Screen 'defender'
            if ($s.Texte -match '\((\d{1,4}),(\d{1,4})\)') {
                Send-Click ([int]$Matches[1]) ([int]$Matches[2])
                Start-Sleep -Seconds 4
                $null = Save-Screen 'defender-demande'
                Send-Yes
            }
        }
        Start-Sleep -Seconds 1
    }
}

try {
    for ($attempt = 1; ; $attempt++) {
        try { Invoke-Preparation; break }
        catch {
            if ($script:TakenOver) { throw }
            $null = Save-Screen 'preparation-ratee'
            Write-Step "Préparation ratée : $($_.Exception.Message). Aucun virus n'a été lancé." 'Yellow'
            Restore-Vm
            if ($attempt -ge 2) { throw "la préparation a raté deux fois (VM remise à son instantané) : $($_.Exception.Message)" }
            Write-Step 'VM remise à son instantané : je recommence une fois.' 'Yellow'
        }
    }

    # ------------------------------------------------------------------ 5. Test
    $testing = $true
    $null = Wait-Guest @('SORTIE') 15 'Test' -Test

    # ------------------------------------------------------------------ 6. Sortie des résultats, dans un dossier neuf et vide
    Write-Step 'Test terminé : ouverture d''un dossier neuf pour les résultats…' 'Cyan'
    $null = Invoke-VBox @('sharedfolder', 'add', $Vm, '--name', 'sortie', '--hostpath', $Arrivee, '--automount', '--transient')
    $limit = (Get-Date).AddMinutes(15)
    while (-not (Get-ChildItem $Arrivee -Recurse -File -Filter 'COPIE-TERMINEE.txt')) {
        if ((Get-Date) -gt $limit) { $null = Save-Screen 'sortie'; throw 'les résultats ne sortent pas de la VM' }
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 2
    $null = Invoke-VBox @('sharedfolder', 'remove', $Vm, '--name', 'sortie', '--transient') -Tolerant
    $etranges = @(Get-ChildItem $Arrivee -Recurse -File | Where-Object { $_.Extension -notin '.txt', '.tsv', '.json', '.jsonl', '.log' })
    if ($etranges.Count) { throw "des fichiers inattendus sont sortis de la VM, je n'y touche pas : $(@($etranges | Select-Object -First 3 -ExpandProperty Name) -join ', ')" }
    $resultat = @(Get-ChildItem $Arrivee -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'RAPPORT.txt') })
    if ($resultat.Count -ne 1) { throw "rapport introuvable dans $Arrivee" }
    $final = $resultat[0].FullName
    if ($VraisVirus) { $final = Join-Path $Sortie $resultat[0].Name; Move-Item -LiteralPath $resultat[0].FullName -Destination $final }
    Write-Step "Résultats copiés : $final" 'Green'

    # ------------------------------------------------------------------ 7. VM éteinte, puis restaurée (jamais de nouvel instantané)
    Write-Step 'Extinction de la VM, puis retour à l''instantané…' 'Cyan'
    $null = Save-Screen 'fin'
    $testing = $false
    Restore-Vm
    Write-Step "VM propre, revenue à « $snapshot »." 'Green'
    Write-Host ''
    Get-Content (Join-Path $final 'RAPPORT.txt') -Encoding UTF8 | Where-Object { $_ -match '^\s+[1-4]\. ' } | ForEach-Object { Write-Step $_.Trim() 'White' }
    Set-Content -LiteralPath (Join-Path $Dossier 'FINI.txt') -Value $final -Encoding UTF8
    Write-Step 'C''EST FINI.' 'Green'
    Exit-Labo 0
}
catch {
    Write-Step "ARRÊT : $($_.Exception.Message)" 'Red'
    if ($testing -and -not $script:TakenOver) { Write-Step 'La VM est laissée telle quelle, sans être restaurée : les résultats qu''elle contient ne sont pas perdus.' 'Yellow' }
    Write-Step "Images de l'écran : $Ecrans" 'Yellow'
    Set-Content -LiteralPath (Join-Path $Dossier 'ECHEC.txt') -Value $_.Exception.Message -Encoding UTF8
    Exit-Labo 1
}
