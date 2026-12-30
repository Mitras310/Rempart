<#
  Rempart - collecte pour l'entraînement du cerveau « programmes », SANS PERSONNE devant l'écran. À lancer sur le PC.

  But : apprendre à Rempart à reconnaître les virus récents (2025-2026). Il lui faut des descriptions de virus (des nombres), pas les virus.
  Le plan (plan-collecte.py) est coupé en tranches. Pour chacune :
    1. la VM repart de son instantané et prend les morceaux de la tranche dans le Datalake de MalwareBazaar, encore chiffrés ;
    2. VM EN MARCHE, elle est isolée : dossiers partagés enlevés, réseau coupé, presse-papiers coupé ;
    3. chaque programme est lu en mémoire et décrit par 2 568 nombres : jamais lancé, jamais écrit déchiffré, même dans la VM ;
    4. un dossier neuf et vide est ouvert pour sortir ces nombres, contrôlés à l'arrivée ;
    5. la VM est restaurée à son instantané : les virus disparaissent avec elle.

  Règles :
    - il ne crée JAMAIS d'instantané ;
    - aucun virus n'arrive sur le PC, même chiffré ;
    - arrêté au milieu (fenêtre fermée, PC éteint, panne d'Internet), il suffit de relancer : il reprend à la tranche suivante ;
    - touche S dans la fenêtre : il finit la tranche en cours, puis s'arrête ;
    - sans -VraisVirus, c'est une RÉPÉTITION : un faux Datalake tenu par ce PC, seulement des programmes de Windows inoffensifs.

  Lancement : E:\RempartLab\LANCER-LA-COLLECTE.cmd (vrais virus) ou E:\RempartLab\REPETITION-COLLECTE.cmd
#>
param(
    [switch]$VraisVirus,
    [string]$Vm = 'Rempart-Test',
    [string]$Labo = 'E:\RempartLab',
    [int]$Tranches = 0,     # s'arrêter après ce nombre de tranches (0 : toutes)
    [switch]$SansPause
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'labo-auto.ps1') -FonctionsSeules -VraisVirus:$VraisVirus -Vm $Vm -Labo $Labo -SansPause:$SansPause

$Collecte = Join-Path $Labo 'collecte'
$Faits = Join-Path $Collecte $(if ($VraisVirus) { 'faits' } else { 'faits-essai' })
$Marque = Join-Path $Collecte 'en-cours.txt'
$Dossier = Join-Path $Collecte "suivi\$stamp-$(if ($VraisVirus) { 'virus' } else { 'essai' })"
$Journal = Join-Path $Dossier 'journal.txt'
$Ecrans = Join-Path $Dossier 'ecrans'
$Nombres = 2568
$PortFaux = 18099

# Les résultats d'une tranche sont-ils entiers et bien ceux qu'on attend ? Renvoie le nombre de programmes lus, ou lève une erreur.
function Test-Slice([string]$Folder, [string]$SliceFile) {
    $names = @(Get-ChildItem $Folder -Recurse -Force | ForEach-Object Name | Sort-Object) -join ' '
    if ($names -ne 'COPIE-TERMINEE.txt fiches.tsv resume.txt traits.bin') { throw "des fichiers inattendus sont sortis de la VM, je n'y touche pas : $names" }
    $sum = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Folder 'resume.txt'))) { $cells = $line -split "`t"; if ($cells.Count -eq 2) { $sum[$cells[0]] = $cells[1] } }
    $bin = Join-Path $Folder 'traits.bin'
    $rows = [int]$sum['lignes']
    if ([int]$sum['nombres'] -ne $Nombres -or (Get-Item $bin).Length -ne [long]$rows * $Nombres * 4) { throw 'le fichier de nombres n''a pas la bonne taille' }
    if ((Get-FileHash $bin -Algorithm SHA256).Hash -ne $sum['empreinte']) { throw 'le fichier de nombres est arrivé abîmé' }
    $wanted = @([IO.File]::ReadAllLines($SliceFile) | Select-Object -Skip 1 | ForEach-Object { ($_ -split "`t")[1] }) -join ' '
    $cards = @([IO.File]::ReadAllLines((Join-Path $Folder 'fiches.tsv')) | Select-Object -Skip 1)
    if ((@($cards | ForEach-Object { ($_ -split "`t")[1] }) -join ' ') -ne $wanted) { throw 'les programmes lus ne sont pas ceux du plan' }
    if (@($cards | Where-Object { ($_ -split "`t")[4] -eq 'lu' }).Count -ne $rows) { throw 'le compte des programmes lus est faux' }
    if ($rows -lt 0.85 * $cards.Count) { throw "seulement $rows programmes lus sur $($cards.Count)" }
    return $rows
}

# Une tranche, de la VM propre à la VM propre.
function Invoke-Slice([string]$Name, [string]$SliceFile) {
    $script:Ecrans = Join-Path $Dossier "ecrans-$Name"
    $arrivee = Join-Path $Dossier "arrivee-$Name-$(Get-Date -Format 'HHmmss')"
    New-Item -ItemType Directory -Force $Ecrans, $arrivee | Out-Null
    Copy-Item $SliceFile (Join-Path $Paquet 'AUTO\tranche.tsv') -Force
    Set-Content -LiteralPath $Marque -Value "$Name $stamp" -Encoding ASCII
    foreach ($p in 'Etat', 'Ordre') { $null = Invoke-VBox @('guestproperty', 'delete', $Vm, "/RempartLab/$p") -Tolerant }
    $script:LastN = $null
    Start-LabVm
    $limit = (Get-Date).AddMinutes(5)
    while ((Get-VmInfo).VMState -ne 'running') { if ((Get-Date) -gt $limit) { throw 'la VM ne démarre pas' }; Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 25   # Windows reprend ses esprits : heure, réseau, dossiers partagés
    Start-GuestScript "cmd /c R:\AUTO\COLLECTE.cmd$(if (-not $VraisVirus) { ' -Essai' })"
    $null = Wait-Guest @('PRET-A-ISOLER') 25 'Téléchargement'
    Close-Openings $etat
    Set-GuestOrder 'ISOLE'
    $null = Wait-Guest @('SORTIE') 15 'Lecture'
    $null = Invoke-VBox @('sharedfolder', 'add', $Vm, '--name', 'sortie', '--hostpath', $arrivee, '--automount', '--transient')
    $limit = (Get-Date).AddMinutes(10)
    while (-not (Test-Path (Join-Path $arrivee 'COPIE-TERMINEE.txt'))) { if ((Get-Date) -gt $limit) { throw 'les résultats ne sortent pas de la VM' }; Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 2
    $null = Invoke-VBox @('sharedfolder', 'remove', $Vm, '--name', 'sortie', '--transient') -Tolerant
    Restore-Vm
    $rows = Test-Slice $arrivee $SliceFile
    if (Test-Path (Join-Path $Faits $Name)) { throw "la tranche $Name est déjà rangée" }
    Move-Item -LiteralPath $arrivee -Destination (Join-Path $Faits $Name)
    Remove-Item -LiteralPath $Ecrans -Recurse -Force   # tout s'est bien passé : les images de l'écran ne servent plus
    return $rows
}

# Touche S : finir la tranche en cours, puis s'arrêter.
function Test-StopKey {
    try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq 'S') { return $true } } } catch { }
    return $false
}

# ================================================================== Vérifications, sans rien toucher
$Host.UI.RawUI.WindowTitle = "Rempart - collecte pour l'entraînement ($(if ($VraisVirus) { 'VRAIS VIRUS' } else { 'répétition' }))"
Write-Host ''
Write-Host $(if ($VraisVirus) { '   REMPART - COLLECTE POUR L''ENTRAÎNEMENT, automatique' } else { '   REMPART - RÉPÉTITION DE LA COLLECTE, sans aucun virus' }) -ForegroundColor Green
Write-Host '   Touche S : finir la tranche en cours, puis s''arrêter. Relancer reprend où il en était.' -ForegroundColor Gray
Write-Host ''
$refus = $null
$etat = $null
$laisse = $false
if (-not (Test-Path $VBox)) { $refus = 'VirtualBox est introuvable.' }
elseif (-not (Test-Path (Join-Path $Paquet 'AUTO\COLLECTE.cmd'))) { $refus = 'Le paquet du labo n''a pas la collecte : relance scripts\prepare-lab.ps1.' }
elseif ($VraisVirus -and -not (Test-Path (Join-Path $Collecte 'plan.json'))) { $refus = 'Le plan de la collecte manque (plan-collecte.py).' }
else {
    $etat = Get-VmInfo
    $modifiee = (New-Object -ComObject VirtualBox.VirtualBox).FindMachine($Vm).CurrentStateModified
    # Une collecte arrêtée en route ne laisse rien d'utile dans la VM. Elle se reconnaît à sa marque et au dernier mot de la VM, qui
    # disparaît dès que l'utilisateur restaure la VM pour s'en servir.
    if ($etat.CurrentSnapshotName -and (Test-Path $Marque) -and "$(@(Invoke-VBox @('guestproperty', 'get', $Vm, '/RempartLab/Etat') -Tolerant)[0])" -match '^Value: \d+\|[A-Z-]+\|collecte : ') { $laisse = $true }
    elseif ($etat.VMState -in 'running', 'paused', 'restoring', 'starting', 'stopping') { $refus = 'La VM est ouverte : quelqu''un s''en sert. Rien n''a été touché.' }
    elseif (-not $etat.CurrentSnapshotName) { $refus = 'La VM n''a aucun instantané : je ne peux pas repartir proprement.' }
    elseif ($modifiee) { $refus = "La VM a changé depuis son instantané (état « $($etat.VMState) ») : des résultats y sont peut-être encore. Restaure-la dans VirtualBox, puis relance." }
    if (-not $refus -and (Get-PSDrive (Split-Path $Labo -Qualifier).TrimEnd(':')).Free -lt 15GB) { $refus = 'Il reste moins de 15 Go sur le disque du labo.' }
}
if ($refus) { Write-Host "   $refus" -ForegroundColor Red; Exit-Labo 2 }

New-Item -ItemType Directory -Force $Dossier, $Ecrans, $Faits | Out-Null
$snapshot = $etat.CurrentSnapshotName
$snapshotId = $etat.CurrentSnapshotUUID
try {
    Add-Type -Namespace RempartLabo -Name Veille -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
    [RempartLabo.Veille]::SetThreadExecutionState([uint32]2147483649) | Out-Null
} catch { }

$faux = $null
try {
    if ($laisse) {
        Write-Step 'La dernière collecte s''était arrêtée en route : la VM revient d''abord à son instantané.' 'Yellow'
        Restore-Vm
        $etat = Get-VmInfo
    }
    if ($VraisVirus) {
        $plan = [IO.File]::ReadAllText((Join-Path $Collecte 'plan.json')) | ConvertFrom-Json
        $ordre = @($plan.ordre)
        $poids = @{}; foreach ($n in $ordre) { $poids[$n] = [double]$plan.tranches.$n.mo }
        $source = Join-Path $Collecte 'tranches'
    }
    else {
        # Le faux Datalake : lancé ici, il s'arrête tout seul, ou à la fin.
        $source = Join-Path $Collecte 'faux'
        $faux = Start-Process python -ArgumentList @('-X', 'utf8', '-I', (Join-Path $Collecte 'faux_datalake.py'), 'servir', $PortFaux, '60') -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $Dossier 'faux-datalake.txt')
        $limit = (Get-Date).AddMinutes(5)
        while ("$(Get-Content (Join-Path $Dossier 'faux-datalake.txt') -Encoding UTF8 -ErrorAction SilentlyContinue)" -notmatch 'prêt') { if ($faux.HasExited -or (Get-Date) -gt $limit) { throw 'le faux Datalake ne démarre pas' }; Start-Sleep -Seconds 1 }
        foreach ($old in @(Get-ChildItem $Faits -Directory)) { Remove-Item -LiteralPath $old.FullName -Recurse -Force }
        $ordre = @('essai')
        $poids = @{ essai = 100.0 }
    }
    $reste = @($ordre | Where-Object { -not (Test-Path (Join-Path $Faits "$_\traits.bin")) })
    Write-Step "Instantané : « $snapshot ». $($ordre.Count - $reste.Count) tranche(s) déjà faite(s), $($reste.Count) à faire. Suivi dans $Dossier" 'Green'
    $done = 0; $minutes = 0.0; $mo = 0.0
    $stopped = $false
    foreach ($name in $reste) {
        Write-Step "Tranche $name ($([int]$poids[$name]) Mo)…" 'Cyan'
        for ($try = 1; ; $try++) {
            $began = Get-Date
            try { $rows = Invoke-Slice $name (Join-Path $source "$name.tsv"); break }
            catch {
                $why = $_.Exception.Message
                if ($script:TakenOver) { throw }
                $null = Save-Screen 'tranche-ratee'
                Write-Step "Tranche ratée : $why" 'Yellow'
                Restore-Vm   # rien d'utile dans la VM : elle est toujours remise au propre
                if ($try -ge 3) { throw "la tranche $name a raté trois fois : $why" }
                Write-Step "VM remise à son instantané, nouvel essai dans $(5 * $try) minutes." 'Yellow'
                Start-Sleep -Seconds (300 * $try)
            }
        }
        $done++; $minutes += ((Get-Date) - $began).TotalMinutes; $mo += $poids[$name]
        $left = ($ordre | Where-Object { -not (Test-Path (Join-Path $Faits "$_\traits.bin")) } | ForEach-Object { $poids[$_] } | Measure-Object -Sum).Sum
        Write-Step ("Tranche $name rangée : $rows programmes lus en {0:0} minutes." -f ((Get-Date) - $began).TotalMinutes) 'Green'
        if ($left) { Write-Step ('Il reste environ {0:0.0} heures.' -f ($left / $mo * $minutes / 60)) 'White' }
        if ($Tranches -and $done -ge $Tranches) { $stopped = $true; break }
        if (Test-StopKey) { $stopped = $true; Write-Step 'Touche S : arrêt demandé. Relance le même fichier pour continuer.' 'Yellow'; break }
    }
    if (Test-Path $Marque) { Remove-Item -LiteralPath $Marque -Force }
    Set-Content -LiteralPath (Join-Path $Dossier 'FINI.txt') -Value "$done tranche(s)" -Encoding UTF8
    if (-not $stopped) { Write-Step 'C''EST FINI : toutes les tranches sont là.' 'Green' }
    $code = 0
}
catch {
    Write-Step "ARRÊT : $($_.Exception.Message)" 'Red'
    Write-Step 'Rien n''est perdu : les tranches finies sont rangées. Relancer le même fichier reprend à la suivante.' 'Yellow'
    Set-Content -LiteralPath (Join-Path $Dossier 'ECHEC.txt') -Value $_.Exception.Message -Encoding UTF8
    $code = 1
}
if ($faux -and -not $faux.HasExited) { try { $faux.Kill() } catch { } }
Exit-Labo $code
