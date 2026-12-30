<#
  Rempart - collecte pour l'entraînement, partie qui tourne DANS LA VM. Lancée par le PC (scripts\lab\collecte-auto.ps1), jamais à la main.

  Une tranche : les morceaux choisis sont pris dans le Datalake de MalwareBazaar (encore chiffrés, et masqués), le PC isole la VM, puis
  chaque programme est lu EN MÉMOIRE et décrit par des nombres. Aucun virus n'est lancé, aucun n'est écrit déchiffré sur le disque :
  Rempart et Defender restent allumés dans la VM. Seuls sortent des nombres et la liste des empreintes.

  -Essai : répétition, le faux Datalake du PC (programmes de Windows inoffensifs).
#>
param([switch]$Essai)

$ErrorActionPreference = 'Stop'
$Lab = 'C:\RempartLab'
$Ici = "$Lab\collecte"
$Racine = Split-Path -Parent $PSScriptRoot
. (Join-Path $Racine 'outils-labo.ps1')
$Host.UI.RawUI.WindowTitle = 'Rempart - collecte pour l''entraînement'
try { [RempartLab.Proc]::DisableQuickEdit(); [RempartLab.Proc]::KeepAwake($true) } catch { }

function Send-Step([string]$Step, [string]$Text) { Send-LabState $Step "collecte : $Text" }
function Stop-Auto([string]$Message) {
    Write-Host $Message -ForegroundColor Red
    Send-Step 'ECHEC' $Message
    exit 1
}
trap { Stop-Auto "$($_.Exception.Message) (ligne $($_.InvocationInfo.ScriptLineNumber))" }

$machine = ''
try { $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 30; $machine = "$($cs.Manufacturer) $($cs.Model)" } catch { }
if ($machine -notmatch 'innotek|VirtualBox') { Write-Host 'Ce script ne tourne que dans la VM.' -ForegroundColor Red; exit 9 }
$alone = $false
$only = New-Object Threading.Mutex($true, 'Global\RempartLaboCollecte', [ref]$alone)
if (-not $alone) { exit 0 }
# L'instantané garde une fenêtre de l'Explorateur ouverte sur d'anciens lanceurs : fermée, pour qu'aucune touche ne puisse tomber dessus.
try { foreach ($w in @((New-Object -ComObject Shell.Application).Windows())) { $w.Quit() } } catch { }

# Rempart.LabSim, avec des nouvelles au PC toutes les 30 secondes ($Count dit où il en est).
function Invoke-Collector([string[]]$Options, [string]$Log, [scriptblock]$Count) {
    $p = Start-Process "$Ici\Rempart.LabSim.exe" -ArgumentList $Options -NoNewWindow -PassThru -RedirectStandardOutput $Log
    $null = $p.Handle
    $told = ''
    while (-not $p.WaitForExit(30000)) {
        $now = & $Count
        if ($now -ne $told) { Send-Step 'TRAVAIL' $now; $told = $now }
    }
    return $p.ExitCode
}

# ------------------------------------------------------------------ 1. Outils et liste, copiés tant que le dossier partagé est là
Send-Step 'TRAVAIL' 'labo trouvé, copie en cours'
if (Test-Path $Ici) { Remove-Item $Ici -Recurse -Force }
New-Item -ItemType Directory -Force "$Ici\morceaux", "$Ici\sortie" | Out-Null
Copy-Item (Join-Path $Racine 'LabSim\Rempart.LabSim.exe'), (Join-Path $PSScriptRoot 'tranche.tsv') $Ici
$total = @([IO.File]::ReadAllLines("$Ici\tranche.tsv")).Count - 1
if ($Essai) {
    & "$Ici\Rempart.LabSim.exe" vv-collecter site | Out-Host
    Send-Step 'TRAVAIL' "le vrai Datalake $(if ($LASTEXITCODE -eq 0) { 'répond à la VM' } else { "ne répond pas à la VM (code $LASTEXITCODE)" }) ; place libre dans la VM : $([int]((Get-PSDrive C).Free / 1GB)) Go"
}

# ------------------------------------------------------------------ 2. Les morceaux, encore chiffrés
$options = @('vv-collecter', 'telecharger', "$Ici\tranche.tsv", "$Ici\morceaux")
if ($Essai) { $options += @('--racine', 'http://10.0.2.2:18099/') }
$code = -1
for ($try = 1; $try -le 4 -and $code -ne 0; $try++) {
    if ($try -gt 1) { Send-Step 'TRAVAIL' "téléchargement à finir (code $code), essai $try"; Start-Sleep -Seconds 60 }
    $code = Invoke-Collector $options "$Ici\telechargement-$try.txt" { "$(@([IO.Directory]::GetFiles("$Ici\morceaux", '*.masque')).Count)/$total morceaux pris" }
    if ($code -eq 8) { break }
    if ($code -eq 1 -and $try -ge 2) { $code = 0 }   # quelques morceaux introuvables : la tranche se lit sans eux
}
if ($code -ne 0) { Stop-Auto "téléchargement impossible (code $code) : $(@(Get-Content "$Ici\telechargement-$([Math]::Min($try, 4)).txt" -Encoding UTF8 -ErrorAction SilentlyContinue)[-1])" }

# ------------------------------------------------------------------ 3. Le PC isole la VM
Send-Step 'PRET-A-ISOLER' "$(@([IO.Directory]::GetFiles("$Ici\morceaux", '*.masque')).Count)/$total morceaux là : le PC peut isoler la VM"
$limit = (Get-Date).AddMinutes(10)
while ((Get-LabOrder) -ne 'ISOLE') {
    if ((Get-Date) -gt $limit) { Stop-Auto 'le PC n''a pas isolé la VM' }
    Start-Sleep -Seconds 2
}

# ------------------------------------------------------------------ 4. Lecture en mémoire. Un fichier piégé fait tomber le programme : relancé, il le saute.
Send-Step 'TRAVAIL' 'VM isolée, lecture en mémoire'
# Dès la première chute, un programme à la fois : une seule lecture est perdue par chute.
function Get-ReadCount { if (Test-Path "$Ici\sortie\travail") { return @([IO.Directory]::GetFiles("$Ici\sortie\travail", '*.tsv')).Count }; return $total }
$code = -1
$chutes = 0
$limit = (Get-Date).AddMinutes(3)
while ($code -ne 0) {
    $options = @('vv-collecter', 'lire', "$Ici\tranche.tsv", "$Ici\morceaux", "$Ici\sortie")
    if ($chutes) { $options += '--un-seul' }
    elseif ($Essai) { $options += @('--panne', '120') }
    $code = Invoke-Collector $options "$Ici\lecture.txt" { "$(Get-ReadCount)/$total programmes lus" }
    if ($code -eq 0) { break }
    # Windows met quelques secondes à voir que le réseau est coupé (code 4, rien n'a été lu).
    if ($code -eq 4) { if ((Get-Date) -gt $limit) { break }; Start-Sleep -Seconds 3; continue }
    $chutes++
    if ($chutes -gt 40) { break }
    Send-Step 'TRAVAIL' "un fichier a fait tomber la lecture (code $code, chute $chutes) : elle reprend à $(Get-ReadCount)/$total"
    Start-Sleep -Seconds 2
}
if ($code -ne 0) { Stop-Auto "lecture impossible (code $code, $chutes chutes) : $(@(Get-Content "$Ici\lecture.txt" -Encoding UTF8 -ErrorAction SilentlyContinue)[-1])" }
Remove-Item "$Ici\morceaux" -Recurse -Force   # avant d'ouvrir un dossier vers le PC : il ne reste que des nombres

# ------------------------------------------------------------------ 5. Sortie, dans le dossier neuf ouvert par le PC
Send-Step 'SORTIE' 'lecture terminée : le PC peut ouvrir le dossier des résultats'
$share = '\\vboxsvr\sortie'
$limit = (Get-Date).AddMinutes(15)
while (-not (Test-Path $share)) {
    if ((Get-Date) -gt $limit) { Stop-Auto 'le dossier des résultats ne s''est pas ouvert' }
    Start-Sleep -Seconds 2
}
foreach ($name in 'traits.bin', 'fiches.tsv', 'resume.txt') { Copy-Item "$Ici\sortie\$name" $share -Force }
Set-Content -Path "$share\COPIE-TERMINEE.txt" -Value ('Copie terminée le {0:dd/MM/yyyy HH:mm:ss}' -f (Get-Date)) -Encoding UTF8
Send-Step 'FINI' 'résultats copiés'
