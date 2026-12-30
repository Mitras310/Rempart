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
    - VM redémarrée, éteinte, figée, ou test en échec : relancée, isolement revérifié, et le test reprend là où il en était (3 fois au plus) ;
    - Windows installe une mise à jour au redémarrage : il le laisse finir (une heure au plus) ;
    - sinon : arrêt propre, une image de l'écran, et la VM reste telle quelle. Relancer le même fichier reprend alors ce test-là.

  Règles :
    - il ne crée JAMAIS d'instantané ;
    - il ne restaure la VM à la fin que si les résultats sont bien arrivés sur le PC ;
    - il refuse de démarrer si la VM est ouverte, ou si elle a changé depuis l'instantané (des résultats y sont peut-être) ;
    - sans -VraisVirus, c'est une RÉPÉTITION : aucun téléchargement, seulement des programmes inoffensifs.

  Lancement : E:\RempartLab\LANCER-LE-TEST.cmd (vrais virus) ou E:\RempartLab\REPETITION-SANS-VIRUS.cmd
#>
param(
    [switch]$VraisVirus,
    [switch]$Longue,        # répétition seulement : aussi longue qu'un vrai test (un quart d'heure), avec une fausse panne au milieu
    [string]$Vm = 'Rempart-Test',
    [string]$Labo = 'E:\RempartLab',
    [switch]$FonctionsSeules,   # collecte-auto.ps1 se sert des mêmes fonctions : s'arrêter avant le test
    [switch]$SansPause      # lancé sans personne : ne pas attendre une touche à la fin
)

$ErrorActionPreference = 'Stop'
$VBox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$Paquet = Join-Path $Labo 'to-vm'
$Sortie = Join-Path $Labo 'sortie-vrais-virus'
$mode = if ($VraisVirus) { 'VIRUS' } else { 'ESSAI' }
$plus = if ($Longue -and -not $VraisVirus) { ' -Longue' } else { '' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Dossier = Join-Path $Labo "auto\$stamp-$($mode.ToLowerInvariant())"
$Arrivee = Join-Path $Dossier 'arrivee'
$Ecrans = Join-Path $Dossier 'ecrans'
$Journal = Join-Path $Dossier 'journal.txt'

# ------------------------------------------------------------------ Outils
function Write-Step([string]$Text, [string]$Color = 'Gray') {
    Write-Host ('{0:HH:mm:ss}  {1}' -f (Get-Date), $Text) -ForegroundColor $Color
    if (-not (Test-Path $Dossier)) { return }
    # Journal lu par quelqu'un d'autre (ou un antivirus) à cet instant : l'écriture n'en est pas gênée. Sinon on réessaie, les lignes en retard
    # partent avec la suivante, et le test continue quoi qu'il arrive. (Le 30/12, un simple suivi du journal a fait perdre 20 lignes ; la
    # reprise d'un test s'appuie dessus.)
    $script:EnRetard = @($script:EnRetard | Where-Object { $_ }) + ('{0:HH:mm:ss}  {1}' -f (Get-Date), $Text)
    for ($i = 0; $i -lt 10; $i++) {
        try {
            $stream = New-Object IO.FileStream($Journal, [IO.FileMode]::Append, [IO.FileAccess]::Write, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($script:EnRetard -join "`r`n") + "`r`n")
                if ($stream.Length -eq 0) { $stream.Write([byte[]](0xEF, 0xBB, 0xBF), 0, 3) }
                $stream.Write($bytes, 0, $bytes.Length)
            }
            finally { $stream.Dispose() }
            $script:EnRetard = @()
            return
        }
        catch { Start-Sleep -Milliseconds 200 }
    }
}

# Une commande de VirtualBox. Son message d'erreur est gardé (stderr n'est pas une exception ici).
function Invoke-VBox([string[]]$Arguments, [switch]$Tolerant) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    # VirtualBox écrit ses accents en UTF-8 ; une fenêtre ordinaire les lirait de travers (« trouv├® », vu le 30/12).
    $letters = $null
    try { $letters = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }
    try { $out = @(& $VBox @Arguments 2>&1 | ForEach-Object { "$_" }) }
    finally {
        $ErrorActionPreference = $old
        if ($letters) { try { [Console]::OutputEncoding = $letters } catch { } }
    }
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

# Windows installe une mise à jour (« Ne désactivez pas votre ordinateur ») : une page d'un seul bleu, toujours le même.
# Un plantage de Windows est d'un autre bleu. Au moindre doute : non.
function Test-UpdatePage {
    try {
        Add-Type -AssemblyName System.Drawing
        $file = Join-Path $Ecrans 'derniere-attente.png'
        $null = Invoke-VBox @('controlvm', $Vm, 'screenshotpng', $file)
        $image = [Drawing.Bitmap]::FromFile($file)
        try {
            $blue = 0; $all = 0
            for ($x = 20; $x -lt $image.Width; $x += 48) {
                for ($y = 12; $y -lt $image.Height; $y += 38) {
                    $c = $image.GetPixel($x, $y); $all++
                    if ([Math]::Abs($c.R - 0) -le 4 -and [Math]::Abs($c.G - 90) -le 4 -and [Math]::Abs($c.B - 158) -le 4) { $blue++ }
                }
            }
            return $all -gt 0 -and $blue / $all -ge 0.95
        }
        finally { $image.Dispose() }
    }
    catch { return $false }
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

# Pavé numérique éteint, ses touches 2 et 8 valent « flèche bas » et « flèche haut » : le texte arriverait troué (vu le 29/12).
function Set-NumLock {
    $lit = Use-VmSession { param($session) @($session.Console.Keyboard.KeyboardLEDs) -contains 1 }
    if (-not $lit) { Send-Scan @('45', 'c5'); Start-Sleep -Milliseconds 300 }
}

function Send-Text([string]$Text) {
    Set-NumLock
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

# La fenêtre « Exécuter » de la VM, lue sur son écran : ouverte (blanc, bas gris), prête à écrire (titre noir : au premier plan ; bord bleu
# du champ : le texte ira dedans), et ce qui y est écrit. Mesuré sur 80 captures du 29/12.
Add-Type -AssemblyName System.Drawing
function Get-RunBox {
    $file = Join-Path $Ecrans 'executer.png'
    if (Test-Path $file) { [IO.File]::Delete($file) }
    $null = Invoke-VBox @('controlvm', $Vm, 'screenshotpng', $file) -Tolerant
    $box = [pscustomobject]@{ Ouverte = $false; Prete = $false; Bas = 0; Encre = 0 }
    if (-not (Test-Path $file)) { return $box }
    try {
        $stream = New-Object IO.MemoryStream(, [IO.File]::ReadAllBytes($file))
        $image = New-Object Drawing.Bitmap($stream)
        try {
            $bottom = $image.Height
            if ($image.Width -lt 500 -or $bottom -lt 400) { return $box }
            # Part des points d'une zone qui ont la couleur attendue.
            $share = {
                param($x0, $x1, $y0, $y1, $step, $r, $g, $b)
                $all = 0; $same = 0
                for ($y = $y0; $y -lt $y1; $y += $step) {
                    for ($x = $x0; $x -lt $x1; $x += $step) {
                        $c = $image.GetPixel($x, $y); $all++
                        if ([Math]::Abs($c.R - $r) -le 10 -and [Math]::Abs($c.G - $g) -le 10 -and [Math]::Abs($c.B - $b) -le 10) { $same++ }
                    }
                }
                $same / $all
            }
            $white = & $share 20 410 ($bottom - 252) ($bottom - 118) 9 255 255 255
            $foot = & $share 20 78 ($bottom - 108) ($bottom - 54) 6 240 240 240   # à gauche de la liste des anciennes commandes, qui peut s'ouvrir dessous
            $edge = & $share 90 380 ($bottom - 157) ($bottom - 156) 9 0 120 215
            $title = 0
            for ($y = $bottom - 248; $y -lt $bottom - 234; $y++) { for ($x = 45; $x -lt 92; $x++) { $c = $image.GetPixel($x, $y); if ($c.R + $c.G + $c.B -lt 240) { $title++ } } }
            $box.Bas = $bottom
            $box.Ouverte = $white -ge 0.6 -and $foot -ge 0.95
            $box.Prete = $box.Ouverte -and $edge -ge 0.95 -and $title -ge 40
            if ($box.Prete) {
                for ($y = $bottom - 152; $y -lt $bottom - 140; $y++) {
                    for ($x = 84; $x -lt 380; $x++) { $c = $image.GetPixel($x, $y); if ($c.R + $c.G + $c.B -lt 300) { $box.Encre++ } }
                }
            }
        }
        finally { $image.Dispose(); $stream.Dispose() }
    }
    catch { }
    return $box
}

# La demande d'autorisation de Windows est-elle à l'écran ? Cadre au milieu : haut bleu (éditeur vérifié), bas gris, reste de l'écran assombri.
# Un haut jaune (programme sans éditeur connu) ne compte pas : le script n'y répond jamais « Oui ».
function Test-ConsentPrompt([string]$File) {
    $own = -not $File
    if ($own) {
        $File = Join-Path $Ecrans 'question.png'
        if (Test-Path $File) { [IO.File]::Delete($File) }
        $null = Invoke-VBox @('controlvm', $Vm, 'screenshotpng', $File) -Tolerant
    }
    if (-not (Test-Path $File)) { return $false }
    try {
        $stream = New-Object IO.MemoryStream(, [IO.File]::ReadAllBytes($File))
        $image = New-Object Drawing.Bitmap($stream)
        try {
            $middle = [int]($image.Width / 2)
            if ($image.Width -lt 800 -or $image.Height -lt 500) { return $false }
            foreach ($x in ($middle - 220), ($middle + 218)) {
                $blue = 0; $grey = 0
                for ($y = 60; $y -lt $image.Height - 60; $y += 2) {
                    $c = $image.GetPixel($x, $y)
                    if ([Math]::Abs($c.R - 118) -le 6 -and [Math]::Abs($c.G - 185) -le 6 -and [Math]::Abs($c.B - 237) -le 6) { $blue++ }
                    elseif ($blue -ge 30 -and [Math]::Abs($c.R - 230) -le 6 -and [Math]::Abs($c.G - 230) -le 6 -and [Math]::Abs($c.B - 230) -le 6) { $grey++ }
                }
                if ($blue -lt 30 -or $blue -gt 90 -or $grey -lt 60) { return $false }
            }
            return $true
        }
        finally { $image.Dispose(); $stream.Dispose() }
    }
    catch { return $false }
}

# Tout réduire (Windows + M, à la place du M d'un clavier français ; à celle d'un clavier anglais, c'est la virgule : l'aperçu du bureau, qui
# garde le clavier), puis Windows + R. La touche Entrée ne part que
# si la fenêtre « Exécuter » est vue à l'écran, avec son texte. Vu le 29/12 : la VM était lente, la fenêtre ne s'était pas ouverte, et
# Entrée a ouvert le fichier choisi dans l'Explorateur, un ancien lanceur de téléchargement.
function Send-RunCommand([string]$Command, [string]$Name) {
    for ($try = 1; $try -le 5; $try++) {
        Send-Scan @('01', '81'); Start-Sleep -Milliseconds 500
        Send-Scan @('e0', '5b', '27', 'a7', 'e0', 'db'); Start-Sleep -Milliseconds 1500
        Send-Scan @('e0', '5b', '13', '93', 'e0', 'db')
        $limit = (Get-Date).AddSeconds(45)
        do {
            Start-Sleep -Seconds 1
            $box = Get-RunBox
            # Ouverte, mais pas au premier plan : un clic sur son titre, comme une personne.
            if ($box.Ouverte -and -not $box.Prete) { Send-Click 200 ($box.Bas - 241); Start-Sleep -Seconds 2 }
        } while (-not $box.Prete -and (Get-Date) -lt $limit)
        if ($box.Prete) {
            Send-Text $Command
            $limit = (Get-Date).AddSeconds(20)
            $last = -100
            while ((Get-Date) -lt $limit) {
                Start-Sleep -Seconds 1
                $box = Get-RunBox
                if (-not $box.Prete) { break }
                if ($box.Encre -ge 7 * [Math]::Min($Command.Length, 40) -and [Math]::Abs($box.Encre - $last) -le 15) {
                    $null = Save-Screen "$Name$try"
                    Send-Enter
                    return
                }
                $last = $box.Encre
            }
        }
        $null = Save-Screen "$Name$try-pas-pret"
        Write-Step "La fenêtre « Exécuter » de la VM n'est pas prête : rien n'est validé, nouvel essai ($try)…" 'Yellow'
        Send-Scan @('01', '81')
    }
    throw 'la fenêtre « Exécuter » ne s''ouvre pas dans la VM'
}

# Juste après une extinction, VirtualBox garde la VM verrouillée quelques secondes et refuse de la rallumer (vu le 29/12) : on patiente.
function Start-LabVm {
    $limit = (Get-Date).AddSeconds(90)
    while ($true) {
        try { $null = Invoke-VBox @('startvm', $Vm, '--type', 'gui'); return }
        catch { if ((Get-Date) -gt $limit -or $_.Exception.Message -notmatch 'locked|0x80bb0007') { throw } }
        Start-Sleep -Seconds 3
        if ((Get-VmInfo).VMState -eq 'running') { return }
    }
}

# Une commande lancée dans la VM. Réussi quand le labo de la VM donne de ses nouvelles.
function Start-GuestScript([string]$Command) {
    $before = Get-GuestState
    for ($try = 1; $try -le 4; $try++) {
        Send-RunCommand $Command "commande$try-"
        for ($i = 0; $i -lt 120; $i++) {   # une VM qui vient de se réveiller met parfois plus d'une minute à ouvrir PowerShell
            Start-Sleep -Seconds 1
            $s = Get-GuestState
            if ($s -and (-not $before -or $s.N -ne $before.N)) { return }
        }
        Write-Step "La VM n'a pas réagi, nouvel essai ($try)…" 'Yellow'
    }
    throw 'le labo ne répond pas dans la VM'
}

# La VM s'est éteinte, a redémarré ou s'est figée pendant le test : on repart, toujours isolée, là où le test en était.
# Trois reprises de suite sans avancer, c'est trop ; dès que trois virus de plus sont passés, le compte repart (douze en tout, au plus).
$script:Repairs = 0
$script:AllRepairs = 0
$script:Progress = 0
function Restart-GuestTest([string]$Why, [bool]$Reset) {
    while ($true) {
        if ($script:Progress -ge 3) { $script:Repairs = 0 }
        $script:Progress = 0
        $script:Repairs++
        $script:AllRepairs++
        if ($script:Repairs -gt 3 -or $script:AllRepairs -gt 12) { throw "$Why, et $($script:AllRepairs - 1) reprises n'ont pas suffi" }
        Write-Step "$Why : je relance le test là où il en était (reprise $script:Repairs sur 3)…" 'Yellow'
        $null = Save-Screen "avant-reprise$script:Repairs"
        $open = @(Get-Openings)
        if ($open.Count) { throw "la VM n'est plus isolée ($($open -join ' ; ')), je ne relance rien" }
        try {
            if ((Get-VmInfo).VMState -ne 'running') { Start-LabVm }
            elseif ($Reset) { $null = Invoke-VBox @('controlvm', $Vm, 'reset') }
            Start-Sleep -Seconds 20
            $null = Invoke-VBox @('guestproperty', 'delete', $Vm, '/RempartLab/Etat') -Tolerant   # un vieil « échec » ne doit pas être relu
            $first = Get-Date
            $began = $first
            $updating = $false
            while ("$((Get-VmInfo).GuestAdditionsRunLevel)" -ne '3') {
                # Une mise à jour ne se coupe pas : les 8 minutes ne comptent qu'une fois sa page partie (une heure au plus).
                if (((Get-Date) - $first).TotalMinutes -lt 60 -and (Test-UpdatePage)) {
                    if (-not $updating) { $updating = $true; Write-Step 'Windows installe une mise à jour dans la VM : je le laisse finir.' 'Yellow' }
                    $began = Get-Date
                }
                $waited = ((Get-Date) - $began).TotalMinutes
                if ($waited -ge 8) { $null = Save-Screen 'pas-de-session'; throw 'Windows ne revient pas sur le bureau après son redémarrage' }
                if ($waited -ge 1.5) { Send-Enter }   # écran d'accueil d'un compte sans mot de passe
                Start-Sleep -Seconds 10
            }
            Start-Sleep -Seconds 40
            Start-GuestScript "cmd /c C:\RempartLab\AUTO\$mode.cmd -Reprise$plus"
            Switch-DefenderOff   # Windows rallume Defender à chaque démarrage
            return
        }
        catch {
            if ($script:TakenOver) { throw }
            $Why = $_.Exception.Message
            $Reset = $true
        }
    }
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
            if ($Test -and $s.Texte -cmatch '^lancement \d') { $script:Progress++ }
            Write-Step "VM : $($s.Texte)" $(if ($s.Etape -eq 'CLE') { 'Yellow' } else { 'White' })
            if ($s.Etape -eq 'CLE') { try { [Console]::Beep(880, 400) } catch { } }
        }
        if ($s -and $s.Etape -in $Wanted) { return $s }
        $broken = ''
        if ($s -and $s.Etape -eq 'ECHEC') {
            $null = Save-Screen 'echec'
            $broken = "la VM signale : $($s.Texte)"
            if (-not $Test) { throw $broken }   # pendant le test, il se reprend après un redémarrage de la VM
        }
        if ($s -and -not $Test -and $s.Etape -in 'AUTORISATION', 'MAINTENANCE' -and ((Get-Date) - $answered).TotalSeconds -ge 8) {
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
        if (-not $why) { $why = $broken }
        if ($why) {
            if (-not $Test) { throw "$What : $why" }
            Restart-GuestTest $why ($silent -or $broken)
            $script:LastChange = Get-Date
            $down = 0
        }
        Start-Sleep -Seconds 2
    }
}

# Defender, dans la VM seulement, par sa fenêtre : la VM dit où est l'interrupteur, le PC clique dessus comme une personne.
function Switch-DefenderOff {
    $handled = ''
    $limit = (Get-Date).AddMinutes(12)
    while ($true) {
        if ((Get-Date) -gt $limit) { throw 'Defender est resté allumé dans la VM' }
        $s = Wait-Guest @('DEFENDER-A-OUVRIR', 'DEFENDER-OUVERT', 'DEFENDER-COUPE', 'TEST') 5 'Page de Defender'
        if ($s.Etape -in 'DEFENDER-COUPE', 'TEST') { return }
        if ($s.N -ne $handled) {
            $handled = $s.N
            if ($s.Etape -eq 'DEFENDER-A-OUVRIR') {
                # Page pas ouverte cette fois : la VM la redemande un peu plus tard, rien n'est perdu.
                try { Send-RunCommand 'windowsdefender://threatsettings' 'ouvrir-defender' } catch { Write-Step $_.Exception.Message 'Yellow' }
                continue
            }
            $null = Save-Screen 'defender'
            if ($s.Texte -match '\((\d{1,4}),(\d{1,4})\)') {
                Send-Click ([int]$Matches[1]) ([int]$Matches[2])
                # Windows demande une autorisation, parfois bien après le clic. Vu le 30/12 : VM lente, « Oui » envoyé 4 secondes après, à
                # l'aveugle ; la question est arrivée ensuite et personne n'y a répondu. La réponse part donc quand la question est VUE.
                $until = (Get-Date).AddSeconds(100)
                $answers = 0
                while ((Get-Date) -lt $until -and $answers -lt 6) {
                    Start-Sleep -Seconds 1
                    $now = Get-GuestState
                    if ($now -and $now.N -ne $handled) { break }   # la VM est passée à la suite
                    if (-not (Test-ConsentPrompt)) { continue }
                    if ($answers -eq 0) { $null = Save-Screen 'defender-demande' }
                    if ($answers % 2 -eq 0) { Send-Yes } else { Send-Scan @('e0', '4b', 'e0', 'cb', '1c', '9c') }
                    $answers++
                    Start-Sleep -Seconds 2
                }
            }
        }
        Start-Sleep -Seconds 1
    }
}

# VM EN MARCHE : plus rien ne la relie au PC ni à Internet. $Info : son état au départ (cartes réseau).
function Close-Openings($Info) {
    $null = Invoke-VBox @('controlvm', $Vm, 'clipboard', 'mode', 'disabled')
    $null = Invoke-VBox @('controlvm', $Vm, 'draganddrop', 'disabled')
    foreach ($n in 1..8) { if ($Info["nic$n"] -and $Info["nic$n"] -ne 'none') { $null = Invoke-VBox @('controlvm', $Vm, "nic$n", 'null') } }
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

if ($FonctionsSeules) { return }

# ================================================================== 0. Vérifications, sans rien toucher
$Host.UI.RawUI.WindowTitle = "Rempart - labo automatique ($mode)"
Write-Host ''
Write-Host $(if ($VraisVirus) { '   REMPART - TEST SUR DE VRAIS VIRUS, automatique' } else { '   REMPART - RÉPÉTITION, sans aucun virus' }) -ForegroundColor Green
Write-Host ''
# Le dernier test du labo, s'il s'est arrêté en route en laissant ses résultats dans la VM, et si la VM est toujours isolée.
function Get-UnfinishedTest {
    $last = Get-ChildItem (Join-Path $Labo 'auto') -Directory -Filter '2*' | Sort-Object Name | Select-Object -Last 1
    if (-not $last -or $last.Name -notlike "*-$mode" -or -not (Test-Path (Join-Path $last.FullName 'ECHEC.txt')) -or (Test-Path (Join-Path $last.FullName 'FINI.txt'))) { return $null }
    if (-not @([IO.File]::ReadAllLines((Join-Path $last.FullName 'journal.txt')) -cmatch 'La VM est laissée telle quelle').Count) { return $null }
    if (@(Get-Openings).Count) { return $null }
    return $last.FullName
}

$refus = $null
$etat = $null
$enRoute = $null
if (-not (Test-Path $VBox)) { $refus = 'VirtualBox est introuvable.' }
elseif (-not (Test-Path (Join-Path $Paquet "AUTO\$mode.cmd"))) { $refus = "Le paquet du labo n'a pas la partie automatique : relance scripts\prepare-lab.ps1." }
else {
    $etat = Get-VmInfo
    if ($etat.CurrentSnapshotName -and $etat.VMState -in 'running', 'paused', 'poweroff', 'aborted') { $enRoute = Get-UnfinishedTest }
    if ($enRoute) { }   # ce test-là est repris, rien d'autre n'est commencé
    elseif ($etat.VMState -in 'running', 'paused', 'restoring', 'starting', 'stopping') { $refus = 'La VM est ouverte : quelqu''un s''en sert. Rien n''a été touché.' }
    elseif (-not $etat.CurrentSnapshotName) { $refus = 'La VM n''a aucun instantané : je ne peux pas repartir proprement.' }
    elseif ((New-Object -ComObject VirtualBox.VirtualBox).FindMachine($Vm).CurrentStateModified) {
        $refus = "La VM a changé depuis son instantané (état « $($etat.VMState) ») : des résultats y sont peut-être encore. " +
            'Dans VirtualBox, restaure ton instantané si tu n''en as plus besoin, puis relance.'
    }
    elseif ((Get-PSDrive (Split-Path $Labo -Qualifier).TrimEnd(':')).Free -lt 15GB) { $refus = 'Il reste moins de 15 Go sur le disque du labo.' }
}
if ($refus) { Write-Host "   $refus" -ForegroundColor Red; Exit-Labo 2 }

if ($enRoute) {
    $Dossier = $enRoute
    $Arrivee = Join-Path $Dossier "arrivee-$stamp"
    $Ecrans = Join-Path $Dossier 'ecrans'
    $Journal = Join-Path $Dossier 'journal.txt'
    Move-Item (Join-Path $Dossier 'ECHEC.txt') (Join-Path $Dossier "echec-avant-$stamp.txt")
}
New-Item -ItemType Directory -Force $Arrivee, $Ecrans, $Sortie | Out-Null
$snapshot = $etat.CurrentSnapshotName
$snapshotId = $etat.CurrentSnapshotUUID
if ($enRoute) { Write-Step "Un test est resté en route dans la VM : je le reprends, sans rien recommencer. Suivi dans $Dossier" 'Green' }
else { Write-Step "Instantané : « $snapshot ». Paquet du $("$(Get-Content (Join-Path $Paquet 'paquet.txt') -TotalCount 1)".Trim()). Suivi dans $Dossier" }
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
    Start-LabVm
    $limit = (Get-Date).AddMinutes(5)
    while ((Get-VmInfo).VMState -ne 'running') {
        if ((Get-Date) -gt $limit) { throw 'la VM ne démarre pas' }
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 25   # Windows reprend ses esprits : heure, réseau, dossiers partagés

    # ------------------------------------------------------------------ 2. Labo et lot
    Write-Step 'Lancement du labo dans la VM (Windows + R)…' 'Cyan'
    Start-GuestScript "cmd /c R:\AUTO\$mode.cmd$plus"
    $null = Wait-Guest @('PRET-A-ISOLER') 20 'Installation et préparation du lot'

    # ------------------------------------------------------------------ 3. Isolement, VM en marche
    Write-Step 'Isolement : dossiers partagés, réseau, presse-papiers…' 'Cyan'
    Close-Openings $etat
    Set-GuestOrder 'ISOLE'

    # ------------------------------------------------------------------ 4. Defender, dans la VM seulement, par sa fenêtre
    Switch-DefenderOff

    # Contrôle fait par la VM (isolement, Rempart, faux Internet). Raté : aucun virus n'a encore été ouvert, on peut tout recommencer.
    $null = Wait-Guest @('TEST', 'SORTIE') 15 'Contrôle'
}

try {
    for ($attempt = 1; -not $enRoute; $attempt++) {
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
    if ($enRoute) { Restart-GuestTest 'test resté en route' $true }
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
