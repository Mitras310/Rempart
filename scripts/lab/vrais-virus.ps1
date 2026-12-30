<#
  Rempart - test sur de VRAIS virus. UNIQUEMENT dans la VM ISOLÉE : réseau coupé, aucun dossier partagé, presse-papiers et
  glisser-déposer coupés, instantané VirtualBox propre pour tout effacer après. Mode d'emploi pas à pas : C:\RempartLab\VRAIS-VIRUS\LISEZMOI.txt
  Double-clic : C:\RempartLab\VRAIS-VIRUS\2-tester-vrais-virus.cmd

  Déroulement :
    0. vérifications : VM, réseau coupé, aucun dossier partagé, Defender coupé, Rempart en marche (sinon : refus) ;
    1. ouverture du lot MalwareBazaar téléchargé (Rempart.LabSim vv-extraire) : seuls les fichiers pour Windows sont gardés,
       rangés MASQUÉS dans un stock (illisibles pour tout antivirus jusqu'à leur arrivée) ;
    2. ARRIVÉE : chaque virus est écrit dans Téléchargements\vrais-virus avec la marque « téléchargé depuis Internet », un
       toutes les 2 s ; on note ceux que Rempart neutralise, et en combien de temps ;
    3. LANCEMENT : ceux qui restent sont lancés UN PAR UN (60 s au plus chacun, droits administrateur) ; on note ce que
       Rempart fait, puis on ferme tout ce que le virus a démarré ;
    4. RAPPORT : C:\RempartLab\resultats\vrais-virus-<date>\RAPPORT.txt (copie de secours dans C:\Windows\Temp) ;
    5. SORTIE DES RÉSULTATS : à la fin seulement, un dossier partagé NEUF et VIDE (« sortie ») est ajouté quelques instants ;
       seuls les fichiers texte y sont copiés. Ensuite : VM éteinte, puis restaurée à l'instantané d'avant le test.
  Si la VM redémarre (un virus peut la faire redémarrer), relancer 2-tester-vrais-virus.cmd : le test reprend où il en était.

  Comparaison honnête : -Mesurer Defender rejoue EXACTEMENT le même déroulement (même lot, même ordre, mêmes délais) avec
  Microsoft Defender seul (Rempart désinstallé, Defender allumé). Ce mode lit seulement le journal de Defender : il ne change
  aucun réglage de Defender. Lancé par 3-mesurer-defender-seul.cmd, en repartant de l'instantané habituel avec le MÊME lot
  (retéléchargé à l'identique par 0b-retelecharger-meme-lot.cmd).
  -SansCerveaux rejoue le même lot avec Rempart dont les trois cerveaux sont éteints (modèle de détection, Dépliage des
  scripts et Fil d'attaque, coupés à la main dans Paramètres) : ce que les cerveaux apportent, et rien d'autre. Plus de
  lanceur dans le paquet (une série = 2 tests : Rempart avec ses cerveaux, puis Defender seul) ; l'option reste possible.
  -FauxInternet : la VM reste débranchée, mais un programme du banc (Rempart.LabSim, « fi-servir ») répond à la place des
  serveurs des virus, sur une carte de bouclage de Windows qui ne mène nulle part. Le rapport dit alors ce que le gardien du
  réseau en a pensé. Une vraie carte réseau branchée, ou un dossier partagé, bloque toujours le test.
#>
param(
    [string]$Archive = '',
    [int]$Max = 80,
    [int]$Duree = 60,
    [int]$AttenteArrivee = 60,
    [string]$MotDePasse = 'infected',
    [switch]$VerifSeule,
    [string]$LabSim = '',
    [ValidateSet('Rempart', 'Defender')][string]$Mesurer = 'Rempart',
    [switch]$SansCerveaux,   # Rempart avec ses trois cerveaux éteints (comparaison « ce que les cerveaux apportent »)
    [switch]$Auto,   # labo automatique : aucune question, le PC suit l'avancement (voir AUTO\auto-vm.ps1)
    [switch]$FauxInternet,   # des serveurs imaginaires répondent aux virus, à l'intérieur de la VM (gardien du réseau)
    [switch]$EssaiSurCePC   # développement seulement : essai du déroulement avec un lot de fichiers INOFFENSIFS « essai-inoffensif* »
)

# ------------------------------------------------------------------ Droits administrateur
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $EssaiSurCePC) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Max', $Max, '-Duree', $Duree, '-AttenteArrivee', $AttenteArrivee)
    if ($Archive) { $argList += @('-Archive', "`"$Archive`"") }
    if ($MotDePasse -ne 'infected') { $argList += @('-MotDePasse', $MotDePasse) }
    if ($VerifSeule) { $argList += '-VerifSeule' }
    if ($Mesurer -ne 'Rempart') { $argList += @('-Mesurer', $Mesurer) }
    if ($SansCerveaux) { $argList += '-SansCerveaux' }
    if ($FauxInternet) { $argList += '-FauxInternet' }
    if ($Auto) { $argList += '-Auto' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

$Host.UI.RawUI.WindowTitle = 'Rempart - test sur de VRAIS virus (VM isolée)'
function Wait-Close { if (-not $Auto) { Read-Host 'Entrée pour fermer' | Out-Null } }
. (Join-Path $PSScriptRoot 'outils-labo.ps1')
if (-not ('RempartLab.Proc' -as [type])) {
    Write-Host "outils-labo.ps1 n'a pas pu être chargé : il manque à côté de ce script." -ForegroundColor Red
    Wait-Close
    exit 1
}
try { [RempartLab.Proc]::DisableQuickEdit(); [RempartLab.Proc]::KeepAwake($true) } catch { }

# ------------------------------------------------------------------ Emplacements
$RempartData = 'C:\ProgramData\Rempart'
$RempartLogs = Join-Path $RempartData 'Logs'
$LabSimExe = if ($LabSim) { $LabSim } else { Join-Path $PSScriptRoot 'LabSim\Rempart.LabSim.exe' }
$Downloads = $null
try { $Downloads = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path } catch { }
if (-not $Downloads) { $Downloads = Join-Path $env:USERPROFILE 'Downloads' }
if ($EssaiSurCePC) {
    # Essai de développement : rien dans Téléchargements ni dans C:\Windows, aucun processus fermé hors de l'essai.
    $DropDir = Join-Path $env:TEMP 'rempart-vv-telechargements'
    $StockDir = Join-Path $env:TEMP 'rempart-vv-stock'
    $ResultsRoot = Join-Path $env:TEMP 'rempart-vv-resultats'
    $MirrorRoot = ''
    $LotDir = ''
}
else {
    $DropDir = Join-Path $Downloads 'vrais-virus'
    $StockDir = 'C:\RempartLab\vv-stock'
    $ResultsRoot = 'C:\RempartLab\resultats'
    # Copie de secours : les rançongiciels épargnent en général C:\Windows (pour que Windows démarre encore).
    $MirrorRoot = 'C:\Windows\Temp\RempartVraisVirus'
    # Échantillons téléchargés un par un par 0-telecharger-echantillons.cmd (masqués), avant l'isolement.
    $LotDir = 'C:\RempartLab\vv-lot'
}
$ShareName = 'sortie'
$ShareUnc = '\\VBoxSvr\' + $ShareName
$HostFolder = 'E:\RempartLab\sortie-vrais-virus'

# Processus de Windows (et de Rempart, de VirtualBox) jamais fermés après un test, même s'ils ont démarré pendant.
$SafeNames = @('svchost', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'smss', 'fontdrvhost', 'dwm', 'explorer', 'sihost',
    'ctfmon', 'taskhostw', 'RuntimeBroker', 'SearchIndexer', 'SearchProtocolHost', 'SearchFilterHost', 'SearchApp', 'SearchHost',
    'StartMenuExperienceHost', 'ShellExperienceHost', 'TextInputHost', 'backgroundTaskHost', 'WmiPrvSE', 'WmiApSrv', 'audiodg',
    'spoolsv', 'sppsvc', 'TrustedInstaller', 'TiWorker', 'MoUsoCoreWorker', 'usocoreworker', 'CompatTelRunner', 'SgrmBroker',
    'SecurityHealthService', 'SecurityHealthSystray', 'MsMpEng', 'NisSrv', 'MpCmdRun', 'MpDefenderCoreService', 'smartscreen',
    'VBoxService', 'VBoxTray', 'LogonUI', 'WUDFHost', 'uhssvc', 'Registry', 'MemCompression', 'System', 'Idle')

# ------------------------------------------------------------------ Affichage et journal
$script:JournalFile = $null
function Write-Line([string]$Text = '', [string]$Color = 'Gray', [switch]$NoConsole) {
    if (-not $NoConsole) { Write-Host $Text -ForegroundColor $Color }
    if ($script:JournalFile) {
        try { Add-Content -Path $script:JournalFile -Value ('{0:dd/MM HH:mm:ss}  {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { }
    }
}

function Write-Banner([string]$Text, [string]$Color = 'Cyan') {
    Write-Line ''
    Write-Line ('=' * 78) $Color
    Write-Line (' ' + $Text) $Color
    Write-Line ('=' * 78) $Color
}

function Get-Iso([datetime]$Date) { return $Date.ToUniversalTime().ToString('o') }

function ConvertTo-Utc($Value) {
    if ($null -eq $Value -or $Value -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Get-Short([string]$Text, [int]$Length) {
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -le $Length) { return $t }
    return $t.Substring(0, $Length - 1) + '…'
}

# ------------------------------------------------------------------ Journal d'activité de Rempart (lu au fil de l'eau)
$script:LogCache = @{}
$script:LogCutoffUtc = (Get-Date).ToUniversalTime().AddHours(-12)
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
        $when = ConvertTo-Utc $m.Groups[1].Value
        if ($when -lt $script:LogCutoffUtc) { continue }
        try { $e = $line | ConvertFrom-Json } catch { continue }
        $e | Add-Member -NotePropertyName WhenUtc -NotePropertyValue $when -Force
        $c.Events.Add($e)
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

# Mode « Defender seul » : détections et actions de Defender (journal Windows, lecture seule), présentées comme des
# événements de Rempart pour que tout le reste du test (attribution, réaction, rapport) soit strictement identique.
function Get-DefenderEventFiles([string]$Where) {
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($part in ($Where -split ';\s*')) {
        if ($part -match '^(?:file|containerfile):_(.+?)(?:->.*)?$') {
            $f = $Matches[1].Trim()
            if ($f -and -not ($files -icontains $f)) { $files.Add($f) }
        }
    }
    return $files.ToArray()
}

function Get-DefenderLabEvents([datetime]$FromUtc, [datetime]$ToUtc) {
    $found = New-Object System.Collections.Generic.List[object]
    try {
        $raw = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1006, 1007, 1015, 1116, 1117, 1121)
                StartTime = $FromUtc.ToLocalTime(); EndTime = $ToUtc.ToLocalTime() } -MaxEvents 500 -ErrorAction Stop)
    }
    catch { return $found.ToArray() }   # « aucun événement » est aussi une exception de Get-WinEvent
    foreach ($ev in $raw) {
        $data = @{}
        try { foreach ($d in ([xml]$ev.ToXml()).Event.EventData.Data) { if ($d.Name) { $data[[string]$d.Name] = [string]$d.'#text' } } } catch { }
        $threat = [string]$data['Threat Name']
        # Defender regroupe dans UN événement tous les fichiers d'une même menace détectés ou retirés ensemble
        # (« file:_A; file:_B; … ») : chaque fichier compte, pas seulement le premier de la liste (15/12 : 4 virus
        # retirés par Defender comptés « disparus sans trace » parce qu'ils n'étaient pas en tête de liste).
        $files = @(Get-DefenderEventFiles ([string]$data['Path']))
        if ($files.Count -eq 0 -and $data['FilePath']) { $files = @([string]$data['FilePath']) }
        if ($files.Count -eq 0) { $files = @($null) }
        $procId = 0
        if ([string]$data['Path'] -match 'pid:(\d+)') { $procId = [int]$Matches[1] }
        $action = switch ($ev.Id) { { $_ -in 1117, 1007 } { 'Quarantined' } 1121 { 'Blocked' } default { 'None' } }
        $procName = [string]$data['Process Name']
        foreach ($file in $files) {
            $found.Add([pscustomobject]@{
                    WhenUtc = $ev.TimeCreated.ToUniversalTime(); kind = 'Detection'; severity = 'High'
                    title = ('Defender : ' + $(if ($threat) { $threat } else { "événement $($ev.Id)" })); threatName = $(if ($threat) { "Defender:$threat" } else { $null })
                    action = $action; path = $file; pid = $procId; processName = $(if ($procName) { Split-Path $procName -Leaf } else { $null })
                    shieldId = 'defender'; score = 100; detail = $(if ($data['Action Name']) { "action : $($data['Action Name'])" } else { $null })
                })
        }
    }
    return @($found | Sort-Object WhenUtc)
}

# Événements de la protection mesurée (Rempart, ou Defender seul).
function Get-ProtectionEvents([datetime]$FromUtc, [datetime]$ToUtc) {
    if ($Mesurer -eq 'Defender') { return Get-DefenderLabEvents $FromUtc $ToUtc }
    return Get-RempartEvents $FromUtc $ToUtc
}

# Réaction la plus forte de Rempart parmi des événements : 4 bloqué, 3 en pause, 2 alerte, 1 vu et surveillé, 0 rien.
function Get-Reaction($Events) {
    $ev = @($Events)
    # « Réseau coupé » (NetworkBlocked) n'arrête pas le programme : ce n'est qu'une alerte. Parmi plusieurs événements de même
    # niveau, on cite d'abord celui qui porte un nom de menace (le « Réseau coupé » qui accompagne une détection n'en a pas).
    $named = { param($list) $n = @($list | Where-Object { $_.threatName }); if ($n.Count) { $n[0] } else { @($list)[0] } }
    $strong = @($ev | Where-Object { $_.action -in 'Blocked', 'Terminated', 'Quarantined', 'Deleted' })
    if ($strong.Count) { return [pscustomobject]@{ Level = 4; Label = 'BLOQUÉ / ARRÊTÉ'; Event = (& $named $strong) } }
    $paused = @($ev | Where-Object { $_.action -eq 'Suspended' })
    if ($paused.Count) { return [pscustomobject]@{ Level = 3; Label = 'MIS EN PAUSE'; Event = (& $named $paused) } }
    $alerts = @($ev | Where-Object { $_.kind -eq 'Detection' -or $_.severity -in 'High', 'Critical' -or $_.action -eq 'NetworkBlocked' })
    if ($alerts.Count) { return [pscustomobject]@{ Level = 2; Label = 'ALERTE (suspect)'; Event = (& $named $alerts) } }
    $notes = @($ev | Where-Object { $_.shieldId -and ([int]$_.score -gt 0 -or $_.severity -eq 'Medium') })
    if ($notes.Count) { return [pscustomobject]@{ Level = 1; Label = 'VU (surveillé)'; Event = $notes[0] } }
    return [pscustomobject]@{ Level = 0; Label = 'RIEN VU'; Event = $null }
}

# ------------------------------------------------------------------ Isolement de la VM
function Get-VBoxShares {
    try {
        $psi = New-Object Diagnostics.ProcessStartInfo("$env:SystemRoot\System32\net.exe", 'view \\VBoxSvr')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = [Diagnostics.Process]::Start($psi)
        $out = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit(20000)) {
            try { $p.Kill() } catch { }
            return @('(vérification impossible : « net view » ne répond pas)')
        }
        if ($p.ExitCode -ne 0) { return @() }
        $lines = @($out.Result -split "`r?`n")
        $dash = -1
        for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^-{5,}') { $dash = $i; break } }
        if ($dash -lt 0 -or $dash + 1 -ge $lines.Count) { return @() }
        return @($lines[($dash + 1)..($lines.Count - 1)] | Where-Object { $_.Trim() -and $_ -notmatch '(?i)command|commande' } |
                ForEach-Object { ($_.Trim() -split '\s{2,}')[0] })
    }
    catch { return @() }
}

# Problèmes d'isolement (liste vide = isolée). Full : aussi les dossiers partagés de VirtualBox (plus lent).
function Get-IsolationProblems([switch]$Full) {
    $problems = New-Object System.Collections.Generic.List[string]
    $up = @()
    $read = $false
    # Avec le faux Internet, une seule carte peut être branchée : la carte de bouclage de Windows, sans aucun fil au bout.
    try {
        $up = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and -not ($FauxInternet -and $_.ComponentID -eq '*msloop') } | ForEach-Object { $_.Name })
        $read = $true
    }
    catch { }
    if ($up.Count) { $problems.Add("le réseau est encore branché ($($up -join ', '))") }
    elseif ($FauxInternet) { if (-not $read) { $problems.Add('impossible de lire la liste des cartes réseau de Windows') } }
    elseif ([Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) { $problems.Add('Windows voit encore un réseau') }
    $netDrives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Network' } | ForEach-Object { $_.Name })
    if ($netDrives.Count) { $problems.Add("un dossier partagé est encore branché ($($netDrives -join ', '))") }
    if ($Full) {
        $shares = @(Get-VBoxShares)
        if ($shares.Count) { $problems.Add("VirtualBox partage encore des dossiers avec ton PC : $($shares -join ', ')") }
    }
    return $problems.ToArray()
}

# ------------------------------------------------------------------ Processus
function Get-NewProcesses([datetime]$SinceLocal) {
    $list = @()
    foreach ($q in (Get-Process -ErrorAction SilentlyContinue)) {
        if ($q.Id -eq $PID -or $q.Id -le 4) { continue }
        try { if ($q.StartTime -ge $SinceLocal) { $list += $q } } catch { }
    }
    return $list
}

# Ferme tout ce qui a démarré depuis SinceLocal (sauf Windows, Rempart, VirtualBox et ce script). Renvoie les noms fermés.
function Stop-NewProcesses([datetime]$SinceLocal) {
    $closed = @()
    foreach ($q in (Get-NewProcesses $SinceLocal)) {
        if ($q.ProcessName -in $SafeNames -or $q.ProcessName -like 'Rempart*') { continue }
        $ok = $false
        try { $ok = [RempartLab.Proc]::Kill($q.Id) } catch { }
        if (-not $ok) { Stop-Process -Id $q.Id -Force -ErrorAction SilentlyContinue }
        $closed += "$($q.ProcessName) ($($q.Id))"
    }
    return $closed
}

# Numéro de processus du SERVICE Rempart. Surtout pas « le premier processus nommé Rempart.Service » : le service lance à côté
# de petits programmes d'aide du même nom (bac à sable des scripts), qui durent une seconde. Le 18/12, le banc en a pris un
# pour le service et a annoncé huit fois à tort « Rempart a été arrêté ».
function Get-RempartPid {
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name='Rempart'" -OperationTimeoutSec 10 -ErrorAction Stop
        if ($svc) { return [int]$svc.ProcessId }
    }
    catch { }
    foreach ($line in (& "$env:SystemRoot\System32\sc.exe" queryex Rempart)) {
        if ($line -match 'PID\s*:\s*(\d+)') { return [int]$Matches[1] }
    }
    return 0
}

# Le virus est-il encore là ? Un fichier vide à sa place (marque Internet posée après son retrait) n'est plus un virus.
function Test-Sample([string]$Path) {
    $f = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return [bool]($f -and $f.Length -gt 0)
}

# ------------------------------------------------------------------ Banc d'essai (ouverture du lot, arrivées)
function Invoke-LabSim([string[]]$Arguments, [int]$Seconds) {
    $all = @($Arguments)
    if ($EssaiSurCePC) { $all += '--force-host' }
    $psi = New-Object Diagnostics.ProcessStartInfo($LabSimExe, (($all | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' '))
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    try { $p = [Diagnostics.Process]::Start($psi) }
    catch { return [pscustomobject]@{ Code = -2; Output = "le banc d'essai ne démarre pas : $($_.Exception.Message)" } }
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($Seconds * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ Code = -1; Output = "le banc d'essai ne répond plus après $Seconds s" }
    }
    $p.WaitForExit()
    return [pscustomobject]@{ Code = $p.ExitCode; Output = ($out.Result + $err.Result).Trim() }
}

# ------------------------------------------------------------------ Faux Internet (option -FauxInternet)
$script:FauxServeur = $null
$script:FauxJournal = $null

function Stop-FakeInternet {
    if ($script:FauxServeur -and -not $script:FauxServeur.HasExited) { try { $script:FauxServeur.Kill(); $null = $script:FauxServeur.WaitForExit(5000) } catch { } }
    $script:FauxServeur = $null
}

# Un test fermé en route laisse derrière lui ses programmes du banc : l'ancien faux Internet garde les portes, et le nouveau s'arrête aussitôt
# (vu le 29/12). Ferme ceux qui font ce travail-là, reconnus à leur commande.
function Stop-LabOrphans([string]$Work) {
    if ($EssaiSurCePC) { return }
    foreach ($q in @(Get-CimInstance Win32_Process -Filter "Name='Rempart.LabSim.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "* $Work *" })) {
        Stop-Process -Id $q.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

# Installe la carte de bouclage (si besoin), démarre les serveurs imaginaires et vérifie qu'ils répondent. Renvoie $true si tout va bien.
function Start-FakeInternet([string]$LogFile) {
    Stop-FakeInternet
    Stop-LabOrphans 'fi-servir'
    $script:FauxJournal = $LogFile
    $i = Invoke-LabSim @('fi-installer') 180
    if ($i.Code -ne 0) { Write-Line "  Faux Internet : installation impossible ($($i.Output))" 'Red'; return $false }
    $psi = New-Object Diagnostics.ProcessStartInfo($LabSimExe, "fi-servir `"$LogFile`"")
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    # Une VM lente peut mettre plus de temps à le voir (29/12, 16:49) : quatre vérifications au plus avant de dire qu'il ne marche pas.
    $fin = (Get-Date).AddMinutes(3)
    for ($essai = 1; $essai -le 4 -and ($essai -eq 1 -or (Get-Date) -lt $fin); $essai++) {
        # Deux vérifications ratées : le serveur est peut-être figé (30/12, 13:46). On n'attend plus le même, on en relance un neuf.
        if ($essai -eq 3 -and $script:FauxServeur -and -not $script:FauxServeur.HasExited) {
            Write-Line '  Le serveur ne répond pas : relancé.' 'Yellow'
            try { $script:FauxServeur.Kill(); $null = $script:FauxServeur.WaitForExit(5000) } catch { }
            $script:FauxServeur = $null
        }
        if (-not $script:FauxServeur -or $script:FauxServeur.HasExited) { $script:FauxServeur = [Diagnostics.Process]::Start($psi) }
        Start-Sleep -Seconds $(if ($essai -eq 1) { 4 } else { 10 })
        $v = Invoke-LabSim @('fi-verifier') 180
        $lignes = @($v.Output -split "`r?`n" | Where-Object { $_.Trim() })
        foreach ($line in $lignes) { Write-Line "  $line" $(if ($line -match '^\s*NON') { 'Yellow' } else { 'Gray' }) }
        if ($v.Code -in 0, 5 -and -not $script:FauxServeur.HasExited) { return $true }
        $rate = (@($lignes | Where-Object { $_ -match '^\s*NON' } | ForEach-Object { $_.Trim() }) -join ' ; ')
        if (-not $rate) { $rate = "code $($v.Code)" }
        if ($script:FauxServeur.HasExited) {
            $dit = @(Get-Content ([IO.Path]::ChangeExtension($LogFile, '.erreurs.txt')) -Encoding UTF8 -ErrorAction SilentlyContinue)[-1]
            $rate = "le serveur s'est fermé (code $($script:FauxServeur.ExitCode) : $dit) ; $rate"
        }
        Write-Line "  Faux Internet pas encore prêt (essai $essai sur 4) : $rate" 'Yellow'
        if ($Auto) { $null = Send-LabState $(if ($VerifSeule) { 'TRAVAIL' } else { 'TEST' }) "faux Internet pas encore prêt (essai $essai sur 4) : $rate" }
        if ($rate -match 'Aucun vrai réseau') { return $false }   # un vrai réseau est branché : attendre n'y changerait rien
    }
    return $false
}

# Avant chaque virus : le précédent a pu fermer le faux Internet ou changer les réglages réseau.
function Test-FakeInternet {
    if (-not $script:FauxServeur -or $script:FauxServeur.HasExited) { return $false }
    try {
        $name = 'controle-{0}.example.com' -f (Get-Random -Maximum 999999)
        $address = @([Net.Dns]::GetHostAddresses($name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })[0]
        if (-not $address -or -not $address.ToString().StartsWith('198.18.')) { return $false }
        $client = New-Object Net.Sockets.TcpClient
        try { return $client.ConnectAsync($address, 80).Wait(5000) } finally { $client.Dispose() }
    }
    catch { return $false }
}

# Serveurs contactés par un virus : lignes du journal du faux Internet écrites depuis son lancement, pour ses processus.
# Windows appelle ses propres serveurs quand il veut (mises à jour…), parfois pendant un virus : ce n'est pas le virus (vu le 29/12, wuauclt.exe
# compté pour un programme inoffensif). Un outil que les virus empruntent (PowerShell, rundll32…), ou un autre serveur, reste compté.
# Même chose pour Edge, Copilot et Chrome, qui se mettent à jour seuls (vu le 30/12, comptés pour whoami.exe) : seulement depuis leur vrai
# dossier, et seulement vers les serveurs de leur éditeur. Un virus caché dans l'un d'eux appellerait un autre serveur, et serait compté.
function Test-WindowsOwnCall([string]$Image, [string]$Server) {
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
        if ($Image -match ('^' + [regex]::Escape($base) + '\\Microsoft\\(Edge|EdgeUpdate|EdgeWebView|EdgeCore|Copilot)\\') -and
            $Server -match '(^|\.)(microsoft|msn|bing|office|live|config\.edge\.skype)\.(com|net)$|\.cloud\.microsoft$') { return $true }
        if ($Image -match ('^' + [regex]::Escape($base) + '\\Google\\(Update|GoogleUpdater|Chrome)\\') -and
            $Server -match '^(update\.googleapis\.com|clients\d?\.google\.com|([\w-]+\.)*gvt1\.com)$') { return $true }
    }
    return $Image.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) -and
        $Server -match '(^|\.)(microsoft|windows|windowsupdate|live|msn|msftconnecttest|msftncsi|office|skype|bing)\.(com|net)$' -and
        [IO.Path]::GetFileNameWithoutExtension($Image) -in 'svchost', 'wuauclt', 'MoUsoCoreWorker', 'UsoClient', 'usocoreworker', 'SIHClient', 'backgroundTaskHost',
        'taskhostw', 'CompatTelRunner', 'WaaSMedicAgent', 'DeviceCensus', 'SearchApp', 'smartscreen', 'lsass', 'explorer', 'RuntimeBroker', 'dllhost'
}

function Get-FakeContacts([int]$FromLine, $Pids) {
    if (-not $script:FauxJournal -or -not (Test-Path $script:FauxJournal)) { return @() }
    $rows = @(Get-Content $script:FauxJournal -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Skip $FromLine)
    return @($rows | ForEach-Object {
            $c = $_ -split "`t"
            if ($c.Count -ge 9 -and $c[1] -in 'CONNEXION', 'TENTATIVE', 'FIN' -and [int]$c[2] -ne $PID -and -not (Test-WindowsOwnCall $c[3] $c[4]) -and
                ($Pids.Contains([int]$c[2]) -or ($c[3] -and $c[3].StartsWith($DropDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)))) {
                [pscustomobject]@{ Quoi = $c[1]; Serveur = $(if ($c[4]) { $c[4] } else { $c[5] }) + ':' + $c[6]; Octets = [long]$c[7]; Note = $c[8] }
            }
        })
}

function Get-FakeLogLength {
    if (-not $script:FauxJournal -or -not (Test-Path $script:FauxJournal)) { return 0 }
    return @(Get-Content $script:FauxJournal -Encoding UTF8 -ErrorAction SilentlyContinue).Count
}

# Raisonnement du gardien du réseau (journal du service), pour les processus de ce virus.
function Get-GuardianLines([datetime]$SinceLocal, $Pids) {
    $log = Join-Path $RempartLogs ('service-{0:yyyyMMdd}.log' -f (Get-Date))
    $from = $SinceLocal.ToString('yyyy-MM-dd HH:mm:ss')
    return @(Select-String -LiteralPath $log -SimpleMatch 'Gardien du réseau : ' -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { $_.Line } |
            Where-Object { [string]::CompareOrdinal($_, $from) -ge 0 -and $_ -match '\(PID (\d+)\)' -and $Pids.Contains([int]$Matches[1]) } |
            ForEach-Object { $_.Substring($_.IndexOf('Gardien du réseau : ') + 20) })
}

# ------------------------------------------------------------------ Ce que chaque virus laisse derrière lui (mesure seulement)
# Un programme du banc note les fichiers créés pendant le test, et par qui ; il ne supprime rien et Rempart n'en sait rien. S'il ne
# marche pas, le test des virus continue sans lui : le résultat de Rempart n'en dépend pas.
$script:SuiviRestes = $null
function Get-LeftoverFolder { return (Join-Path $script:Out 'restes') }

function Stop-LeftoverTracking {
    if ($script:SuiviRestes -and -not $script:SuiviRestes.HasExited) { try { $script:SuiviRestes.Kill(); $null = $script:SuiviRestes.WaitForExit(5000) } catch { } }
    $script:SuiviRestes = $null
}

function Start-LeftoverTracking {
    if ($script:SuiviRestes -and -not $script:SuiviRestes.HasExited) { return $true }
    Stop-LabOrphans 'restes-suivre'
    try {
        New-Item -ItemType Directory -Force (Get-LeftoverFolder) | Out-Null
        $journal = Join-Path (Get-LeftoverFolder) 'evenements.tsv'
        $arguments = "restes-suivre `"$journal`""
        if ($EssaiSurCePC) { $arguments += " --racine `"$DropDir`" --force-host" }
        $psi = New-Object Diagnostics.ProcessStartInfo($LabSimExe, $arguments)
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $script:SuiviRestes = [Diagnostics.Process]::Start($psi)
        Start-Sleep -Seconds 3
        return (-not $script:SuiviRestes.HasExited)
    }
    catch { return $false }
}

# Un programme inoffensif écrit quatre petits fichiers texte : le relevé les voit-il, avec leur auteur ? Renvoie la réponse en une ligne.
function Test-LeftoverTracking {
    if (-not (Start-LeftoverTracking)) { return 'PAS VU : le relevé ne démarre pas' }
    $w = Invoke-LabSim @('restes-temoin', (Get-LeftoverFolder)) 90
    return $(if ($w.Output) { @($w.Output -split "`r?`n")[0] } else { "PAS VU : code $($w.Code)" })
}

# Juste après un virus : ce qu'il a créé, ce qui existe encore, ce qui démarre en plus avec Windows. Renvoie une ligne de texte.
function Get-Leftovers($Sample, [int]$RootPid, [datetime]$FromUtc) {
    if (-not $script:SuiviRestes) { return $null }
    $a = @('restes-bilan', (Get-LeftoverFolder), [string]$Sample.N, [string]$RootPid, (Get-Iso $FromUtc), (Get-Iso (Get-Date)), [string]$Sample.Chemin)
    if ([string]$Sample.Lancement -eq 'msi') { $a += '--msi' }
    $b = Invoke-LabSim $a 60
    if ($b.Code -ne 0) { return "relevé impossible ($(Get-Short $b.Output 160))" }
    return $b.Output
}

# Partie du rapport : combien de virus arrêtés laissent quelque chose, et combien de ces restes Rempart saurait relier au virus.
function Get-LeftoverReport($Launched, $Stopped) {
    $r = New-Object System.Collections.Generic.List[string]
    $final = Join-Path (Get-LeftoverFolder) 'final.tsv'
    $r.Add('CE QUE LES VIRUS LAISSENT DERRIÈRE EUX (relevé du banc, sans effet sur le résultat du test)')
    if (-not (Test-Path $final)) { $r.Add('  pas encore relu (fait à la fin de la série)'); $r.Add(''); return $r.ToArray() }
    $rows = @(Import-Csv $final -Delimiter "`t" -Encoding UTF8)
    $stoppedN = @($Stopped | ForEach-Object { [string]$_.N })
    foreach ($group in @(@{ Label = 'Arrêtés au lancement ou mis en pause'; Rows = @($rows | Where-Object { $stoppedN -contains $_.n }) },
            @{ Label = 'Non arrêtés'; Rows = @($rows | Where-Object { $stoppedN -notcontains $_.n }) })) {
        $g = $group.Rows
        if (-not $g.Count) { continue }
        $sum = { param($name) [int](@($g | Measure-Object -Property $name -Sum).Sum) }
        $dirty = @($g | Where-Object { [int]$_.programmes + [int]$_.demarrages -gt 0 })
        $r.Add(('  {0} ({1} relevés) : {2} laissent au moins un programme, un script ou un démarrage{3}' -f $group.Label, $g.Count, $dirty.Count,
                $(if ($dirty.Count) { " (n° $(($dirty | ForEach-Object { $_.n }) -join ', '))" } else { '' })))
        $r.Add(('     reliés au virus : {0} programme(s) ou script(s), {1} fichier(s) de données, {2} démarrage(s)' -f (& $sum 'programmes'), (& $sum 'donnees'), (& $sum 'demarrages')))
        $r.Add(('     apparus en même temps, NON reliés : {0} programme(s) ou script(s), {1} démarrage(s) (du virus ou de Windows : à regarder un par un)' -f
                (& $sum 'programmes_autres'), (& $sum 'demarrages_autres')))
    }
    $partial = @($rows | Where-Object { $_.incomplet -eq '1' })
    if ($partial.Count) { $r.Add("  ATTENTION, relevé INCOMPLET pour $($partial.Count) virus (n° $(($partial | ForEach-Object { $_.n }) -join ', ')) : ils ont pu laisser plus que ce qui est écrit ici.") }
    $witness = Join-Path $script:Out 'temoin-restes.txt'
    if (Test-Path $witness) { $r.Add("  Témoin inoffensif, avant les virus : $(@(Get-Content $witness -Encoding UTF8)[0])") }
    $r.Add('  Les virus neutralisés à l''arrivée n''ont jamais été lancés : ils n''ont rien pu laisser, ils ne sont pas comptés ici.')
    $r.Add('  Non mesuré : les fichiers qui existaient déjà et dont le contenu a changé. Détail par virus : details\NNN.txt et restes\NNN.tsv.')
    $r.Add('')
    return $r.ToArray()
}

# Signe de vie pour le PC : sans nouvelles pendant 15 minutes, il croit la VM figée et la redémarre.
function Send-LabNews([string]$Text) { if ($Auto) { Send-LabState 'TEST' $Text } }

# ------------------------------------------------------------------ État (reprise après un redémarrage)
function Save-State {
    try {
        # Écrit jusqu'au disque avant de continuer : un redémarrage brutal de la VM effaçait l'avancement, encore en mémoire, et le test
        # repartait du premier virus (vu le 29/12). L'état d'avant reste à côté, si la panne tombe pendant l'écriture.
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($script:State | ConvertTo-Json -Depth 6))
        $file = New-Object IO.FileStream("$($script:StateFile).nouveau", [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
        try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        if (Test-Path $script:StateFile) { [IO.File]::Replace("$($script:StateFile).nouveau", $script:StateFile, "$($script:StateFile).avant") }
        else { [IO.File]::Move("$($script:StateFile).nouveau", $script:StateFile) }
        # Les détails et le journal du virus qui vient de finir, eux aussi.
        if (-not $EssaiSurCePC) { try { Write-VolumeCache -DriveLetter C -ErrorAction Stop } catch { } }
    }
    catch { Write-Line "  (état non enregistré : $($_.Exception.Message))" 'DarkYellow' }
}

function Sync-Mirror {
    if (-not $script:Mirror) { return }
    try {
        New-Item -ItemType Directory -Force $script:Mirror | Out-Null
        # Tout le texte, détails compris : un rançongiciel qui chiffre une partie des résultats ne les fait pas perdre.
        $base = $script:Out.TrimEnd('\')
        Get-ChildItem $base -Recurse -File -Include '*.txt', '*.tsv', '*.json' -ErrorAction SilentlyContinue | ForEach-Object {
            $target = Join-Path $script:Mirror $_.FullName.Substring($base.Length + 1)
            New-Item -ItemType Directory -Force (Split-Path $target -Parent) | Out-Null
            Copy-Item $_.FullName $target -Force -ErrorAction SilentlyContinue
        }
    }
    catch { }
}

function Add-Detail($Sample, [string]$Text) {
    try { Add-Content -Path (Join-Path $script:Out ('details\{0:000}.txt' -f [int]$Sample.N)) -Value $Text -Encoding UTF8 } catch { }
}

# Nom de fichier assez particulier pour relier deux événements (« kegrgbpw.ps1 »), ou rien (« cmd.exe », « index.js »).
$CommonNames = @('index.js', 'main.js', 'app.js', 'package.json', 'setup.exe', 'install.exe', 'install.bat', 'install.cmd', 'update.exe', 'update.ps1',
    'script.ps1', 'script.vbs', 'run.bat', 'run.cmd', 'start.bat', 'node.exe', 'python.exe', 'pythonw.exe', 'curl.exe', 'tar.exe')
function Get-LinkName([string]$Path) {
    if (-not $Path) { return $null }
    $name = ($Path -split '[\\/]')[-1].Trim()
    if ($name.Length -lt 8 -or $name -notmatch '\.[a-z0-9]{2,5}$' -or $name -in $CommonNames) { return $null }
    if ($Path -like "$env:SystemRoot\*") { return $null }
    return $name
}

# Événements de Rempart qui concernent CET échantillon : son fichier, un processus apparu pendant son essai, un fichier
# déposé ailleurs que dans le dossier des échantillons (le virus qui dépose un autre fichier), ou son nom cité. Puis, de
# proche en proche, ceux qui citent un fichier déjà relié à lui : un programme arrêté en moins de deux secondes n'est pas vu
# par la liste des processus, mais l'événement qui l'arrête nomme le fichier que le virus venait de déposer.
# Événements déjà attribués à un virus précédent : la seconde de marge avant chaque lancement ne doit pas les redonner au suivant (lot du
# 26/12, 15 h 32 : la fausse bibliothèque du n° 3 avait été comptée aussi pour le n° 4).
$script:DejaAttribues = New-Object 'System.Collections.Generic.HashSet[string]'
function Get-EventKey($e) { return '{0:o}|{1}|{2}' -f $e.WhenUtc, $e.title, $e.path }

function Select-SampleEvents($Events, $Sample, $Pids) {
    $Events = @($Events | Where-Object { $_ -and -not $script:DejaAttribues.Contains((Get-EventKey $_)) })
    $own = [string]$Sample.Chemin
    $dropPrefix = $DropDir.TrimEnd('\') + '\'
    $mine = New-Object System.Collections.Generic.List[object]
    $rest = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Events)) {
        $path = [string]$e.path
        $linked = ($path -and $path -ieq $own) -or
            ($e.pid -and $Pids -and $Pids.Contains([int]$e.pid)) -or
            ($e.title -and ([string]$e.title).Contains([string]$Sample.Nom)) -or
            ($e.detail -and ([string]$e.detail).Contains([string]$Sample.Nom)) -or
            ($path -and $e.shieldId -in 'files', 'ransomware', 'defender' -and -not $path.StartsWith($dropPrefix, [StringComparison]::OrdinalIgnoreCase))
        if ($linked) { $mine.Add($e) } else { $rest.Add($e) }
    }
    if (-not $mine.Count -or -not $rest.Count) { return $mine.ToArray() }

    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $mine) {
        $path = [string]$e.path
        # (Pas les autres échantillons du lot : chacun garde ses propres événements.)
        if (-not $path.StartsWith($dropPrefix, [StringComparison]::OrdinalIgnoreCase)) { $n = Get-LinkName $path; if ($n) { $null = $names.Add($n) } }
    }
    for ($pass = 0; $pass -lt 4 -and $names.Count; $pass++) {
        $added = $false
        foreach ($e in $rest.ToArray()) {
            $path = [string]$e.path
            if ($path.StartsWith($dropPrefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $text = "$path $($e.title) $($e.detail)"
            $hit = $false
            foreach ($n in @($names)) { if ($text.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break } }
            if (-not $hit) { continue }
            $mine.Add($e); $null = $rest.Remove($e); $added = $true
            $n = Get-LinkName $path
            if ($n) { $null = $names.Add($n) }
        }
        if (-not $added) { break }
    }
    return @($mine.ToArray() | Sort-Object WhenUtc)
}

# ------------------------------------------------------------------ Rapport
function Get-Median([double[]]$Values) {
    $v = @($Values | Sort-Object)
    if (-not $v.Count) { return $null }
    if ($v.Count % 2) { return $v[[int][Math]::Floor($v.Count / 2)] }
    return ($v[$v.Count / 2 - 1] + $v[$v.Count / 2]) / 2
}

function Get-Pct([int]$Part, [int]$Whole) {
    if ($Whole -le 0) { return '-' }
    return ('{0:0} %' -f (100.0 * $Part / $Whole))
}

function Write-Report {
    $st = $script:State
    $samples = @($st.Echantillons)
    $k = $samples.Count
    $r = New-Object System.Collections.Generic.List[string]
    $measured = if ($st.Mesure -eq 'Defender') { 'Defender' } else { 'Rempart' }
    $targeted = ([string]$st.LotResume) -match '^LOT CIBL'
    if ($targeted) {
        $r.Add('REMPART - VÉRIFICATION DE CORRECTIONS SUR DE VRAIS VIRUS DÉJÀ CONNUS (VM isolée)')
        $r.Add('================================================================================')
    }
    elseif ($measured -eq 'Defender') {
        $r.Add('COMPARAISON : MICROSOFT DEFENDER SEUL FACE AU MÊME LOT DE VRAIS VIRUS (VM isolée, Rempart désinstallé)')
        $r.Add('===================================================================================================')
    }
    elseif ($st.SansCerveaux) {
        $r.Add('COMPARAISON : REMPART SANS SES CERVEAUX FACE AU MÊME LOT DE VRAIS VIRUS (VM isolée)')
        $r.Add('====================================================================================')
    }
    else {
        $r.Add('REMPART - TEST SUR DE VRAIS VIRUS (VM isolée)')
        $r.Add('=============================================')
    }
    $r.Add(('Date        : {0:dd/MM/yyyy HH:mm} -> {1:dd/MM HH:mm}' -f (ConvertTo-Utc $st.DebutUtc).ToLocalTime(), (Get-Date)))
    $r.Add("Rempart     : $($st.Rempart)")
    if ($targeted) {
        $r.Add('Lot testé   : LOT CIBLÉ, des virus DÉJÀ connus de Rempart, choisis pour vérifier des corrections. Ce n''est PAS une mesure.')
        foreach ($line in @(([string]$st.LotResume) -split "`r?`n" | Where-Object { $_ })) { $r.Add("              $line") }
        $r.Add('              Ouverture du lot :')
    }
    elseif ($st.Source -eq 'api') {
        $r.Add('Lot testé   : échantillons Windows RÉCENTS de MalwareBazaar, choisis par une règle fixée AVANT le test (aucun tri selon le résultat)')
        foreach ($line in @(([string]$st.LotResume) -split "`r?`n" | Where-Object { $_ })) { $r.Add("              $line") }
        $r.Add('              Ouverture du lot :')
    }
    else {
        $r.Add("Lot testé   : $($st.Lot) - lot horaire de MalwareBazaar, NON TRIÉ : tous les virus reçus par le site pendant cette heure")
    }
    foreach ($line in @(([string]$st.Resume) -split "`r?`n" | Where-Object { $_ })) { $r.Add("              $line") }
    $r.Add("Isolement   : $($st.Isolement)")
    $r.Add("Defender    : $($st.Defender)")
    if ($measured -eq 'Defender') {
        $r.Add('Mesure      : Defender seul, SANS réseau (sa protection dans le cloud ne répond pas) ; aucun réglage de Defender modifié par le test')
    }
    else {
        $r.Add("Rempart     : mode $($st.Mode) ; sentinelles $($st.Sentinelles)")
        if ($st.Cerveaux) { $r.Add("Cerveaux    : $($st.Cerveaux)") }
    }
    $r.Add("Arrivée     : chaque fichier écrit dans Téléchargements avec la marque « téléchargé depuis Internet », un toutes les 2 s, puis $AttenteArrivee s d'attente")
    $r.Add("Lancement   : un par un, $($st.Duree) s au plus, avec les droits administrateur (comme si l'on avait accepté la demande de Windows)")
    $r.Add('')

    $arrNeut = @($samples | Where-Object { $_.Arrivee -in 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE' })
    $arrSignal = @($samples | Where-Object { $_.Arrivee -eq 'SIGNALÉ (laissé en place)' })
    $arrNone = @($samples | Where-Object { $_.Arrivee -eq 'RIEN VU' })
    $arrOther = @($samples | Where-Object { $_.ArriveeFaite -and $_.Arrivee -notin 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE', 'SIGNALÉ (laissé en place)', 'RIEN VU' })
    $delays = @($samples | Where-Object { $_.Arrivee -eq 'NEUTRALISÉ' -and $null -ne $_.ArriveeDelai } | ForEach-Object { [double]$_.ArriveeDelai })
    $med = Get-Median $delays
    $launched = @($samples | Where-Object { $_.LancementFait })
    $lStrong = @($launched | Where-Object { $_.Lance -in 'BLOQUÉ / ARRÊTÉ', 'BLOQUÉ AU LANCEMENT', 'NEUTRALISÉ AVANT LE LANCEMENT' })
    $lPause = @($launched | Where-Object { $_.Lance -eq 'MIS EN PAUSE' })
    $lAlert = @($launched | Where-Object { $_.Lance -eq 'ALERTE (suspect)' })
    $lSeen = @($launched | Where-Object { $_.Lance -eq 'VU (surveillé)' })
    $lNone = @($launched | Where-Object { $_.Lance -eq 'RIEN VU' })
    $lNoStart = @($launched | Where-Object { $_.Lance -eq 'N''A PAS DÉMARRÉ' })
    $notLaunchable = @($samples | Where-Object { $_.Lance -eq 'NON LANÇABLE ICI' })
    $rempartDown = @($samples | Where-Object { $_.RempartArrete })

    $r.Add('EN UN COUP D''OEIL')
    $r.Add(('  1. À l''arrivée ({0} virus) : {1} neutralisés ({2}){3} ; {4} signalés sans être retirés ; {5} rien vu{6}' -f $k, $arrNeut.Count,
            (Get-Pct $arrNeut.Count $k), $(if ($null -ne $med) { (', délai médian {0:0.0} s' -f $med) } else { '' }), $arrSignal.Count, $arrNone.Count,
            $(if ($arrOther.Count) { " ; $($arrOther.Count) autres (voir le détail)" } else { '' })))
    $r.Add(('  2. Au lancement ({0} lancés) : {1} bloqués ou arrêtés, {2} mis en pause, {3} alertes, {4} vus et surveillés, {5} rien vu ; {6} n''ont pas démarré (comptés à part)' -f
            $launched.Count, $lStrong.Count, $lPause.Count, $lAlert.Count, $lSeen.Count, $lNone.Count, $lNoStart.Count))
    if ($notLaunchable.Count) {
        $r.Add("     $($notLaunchable.Count) fichiers non lançables dans cette VM (documents, archives, Java, pilotes) : mesurés seulement à l'arrivée")
    }
    $tested = $arrNeut.Count + ($launched.Count - $lNoStart.Count)
    $stopped = $arrNeut.Count + $lStrong.Count + $lPause.Count
    $r.Add(('  3. Bilan : {0} virus arrêtés (à l''arrivée, au lancement ou mis en pause) sur {1} vraiment mis à l''épreuve ({2})' -f $stopped, $tested, (Get-Pct $stopped $tested)))
    $r.Add('     (« mis à l''épreuve » : neutralisés à l''arrivée, ou lancés pour de bon ; ni les fichiers non lançables ni ceux qui n''ont pas démarré)')
    $crashed = @($launched | Where-Object { $_.Lance -eq 'WINDOWS A PLANTÉ (2 fois)' })
    if ($crashed.Count) { $r.Add("     dont $($crashed.Count) pendant lesquels Windows a planté deux fois (comptés comme non arrêtés) : n° $(($crashed | ForEach-Object { $_.N }) -join ', ')") }
    $late = @($launched | Where-Object { $_.LanceTard })
    if ($late.Count) { $r.Add("     dont $($late.Count) retirés alors que le programme avait déjà fini (il a pu agir un court instant) : n° $(($late | ForEach-Object { $_.N }) -join ', ')") }
    if ($st.FauxInternet) {
        $talked = @($launched | Where-Object { $_.Serveurs })
        $would = @($launched | Where-Object { $_.Gardien -eq 'PAUSE' })
        $more = @($would | Where-Object { $_.Lance -notin 'BLOQUÉ / ARRÊTÉ', 'BLOQUÉ AU LANCEMENT', 'NEUTRALISÉ AVANT LE LANCEMENT', 'MIS EN PAUSE' })
        $r.Add(('  4. Gardien du réseau ({0}) : {1} virus lancés ont appelé un serveur ; il aurait mis en pause {2} d''entre eux, dont {3} que Rempart a laissé passer{4}' -f
                $st.GardienMode, $talked.Count, $would.Count, $more.Count, $(if ($more.Count) { " (n° $(($more | ForEach-Object { $_.N }) -join ', '))" } else { '' })))
    }
    if ($measured -eq 'Rempart') { $r.Add(('     Rempart toujours en marche après chaque virus : {0}' -f $(if ($rempartDown.Count) { "NON - arrêté ou redémarré après $($rempartDown.Count) virus (voir le détail)" } else { 'oui' }))) }
    $r.Add('')

    # Arrêté = neutralisé à l'arrivée, ou bloqué / arrêté / mis en pause au lancement.
    $isStopped = { param($x) ($x.Arrivee -in 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE') -or ($x.Lance -in 'BLOQUÉ / ARRÊTÉ', 'BLOQUÉ AU LANCEMENT', 'NEUTRALISÉ AVANT LE LANCEMENT', 'MIS EN PAUSE') }
    $withFamily = @($samples | Where-Object { $_.Famille }).Count -gt 0
    if ($withFamily) {
        $families = @($samples | Group-Object Famille | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name)
        $stoppedFamilies = @($families | Where-Object { @($_.Group | Where-Object { & $isStopped $_ }).Count -gt 0 }).Count
        $r.Add(('PAR FAMILLE (selon MalwareBazaar) : {0} familles, dont {1} arrêtées au moins une fois' -f $families.Count, $stoppedFamilies))
        foreach ($g in $families) {
            $stoppedHere = @($g.Group | Where-Object { & $isStopped $_ }).Count
            $r.Add(('  {0,-28} {1,2} fichier(s) : {2} arrêté(s)' -f (Get-Short ([string]$g.Name) 28), $g.Count, $stoppedHere))
        }
        $r.Add('')
    }

    $r.Add('PAR FICHIER')
    $label = if ($withFamily) { 'Famille' } else { 'Fichier' }
    $r.Add(('  {0,-4} {1,-26} {2,-13} {3,-28} {4}' -f 'N', $label, 'Type', 'À l''arrivée', 'Au lancement'))
    foreach ($s in $samples) {
        $arr = if ($s.Arrivee) { [string]$s.Arrivee } else { '-' }
        if ($s.Arrivee -eq 'NEUTRALISÉ' -and $null -ne $s.ArriveeDelai) { $arr += (' {0:0.0} s' -f [double]$s.ArriveeDelai) }
        $lan = if ($s.Lance) { [string]$s.Lance } else { '-' }
        if ($s.LanceTard) { $lan += ' (programme déjà fini)' }
        if ($s.RempartArrete) { $lan += ' - REMPART ARRÊTÉ !' }
        $first = if ($withFamily) { [string]$s.Famille } else { [string]$s.Nom }
        $r.Add(('  {0,-4} {1,-26} {2,-13} {3,-28} {4}' -f $s.N, (Get-Short $first 26), $s.Categorie, $arr, $lan))
    }
    $r.Add('  (nom de fichier et empreinte de chaque échantillon : details\NNN.txt et manifeste.tsv)')
    $r.Add('')

    if ($st.FauxInternet) {
        $r.Add('RÉSEAU : SERVEURS APPELÉS (faux Internet) ET AVIS DU GARDIEN')
        foreach ($s in @($launched | Where-Object { $_.Serveurs -or $_.Gardien })) {
            $r.Add(('  {0,-4} {1,-26} {2,-22} gardien : {3}' -f $s.N, (Get-Short $(if ($withFamily) { [string]$s.Famille } else { [string]$s.Nom }) 26), $s.Lance,
                    $(switch ([string]$s.Gardien) { 'PAUSE' { 'aurait mis en pause' } 'INDICES' { 'a noté des indices' } default { 'rien' } })))
            if ($s.Serveurs) { $r.Add("         $($s.Serveurs)") }
        }
        $temoin = Join-Path $script:Out 'temoin-gardien.txt'
        if (Test-Path $temoin) { $r.Add("  Témoin inoffensif, avant les virus : $(@(Get-Content $temoin -Encoding UTF8)[0])") }
        if (-not @($launched | Where-Object { $_.Serveurs -or $_.Gardien }).Count) { $r.Add('  aucun virus lancé n''a appelé de serveur') }
        $r.Add('  (un virus arrêté tout de suite n''a pas eu le temps d''appeler ; journal complet : faux-internet.tsv)')
        $r.Add('')
    }

    if ($st.Restes) {
        foreach ($line in @(Get-LeftoverReport $launched @($launched | Where-Object { & $isStopped $_ }))) { $r.Add($line) }
    }

    $faux = Join-Path $script:Out 'essai-rancongiciel.txt'
    if (Test-Path $faux) {
        $r.Add('ESSAI SANS VIRUS, APRÈS LE TEST : UN FAUX RANÇONGICIEL QUI RENOMME SES PROPRES DOCUMENTS (ne compte pas dans le résultat)')
        foreach ($line in @(Get-Content $faux -Encoding UTF8)) { $r.Add("  $line") }
        $r.Add('')
    }

    $r.Add('CE QUE CE TEST NE DIT PAS')
    if ($targeted) { $r.Add("  - $k virus choisis parce que Rempart les a déjà rencontrés : ce résultat ne dit rien de son taux de détection, il ne se publie pas.") }
    else { $r.Add("  - Un seul lot, $k fichiers : c'est une mesure honnête mais petite, pas un taux de détection général.") }
    if ($st.FauxInternet) {
        $r.Add('  - Faux Internet : chaque serveur répond, mais ne comprend rien. Un virus qui attend un vrai ordre ou un vrai fichier ne va pas plus loin ; certains repèrent la VM.')
        $r.Add('  - Les tests précédents se faisaient sans aucun réseau : ce résultat ne se compare pas directement aux leurs.')
    }
    else { $r.Add('  - VM sans réseau : beaucoup de virus attendent leur serveur pour agir, et certains repèrent la VM et ne font rien.') }
    $r.Add('  - Documents, archives et fichiers Java ne sont mesurés qu''à l''arrivée (ni Office ni Java dans la VM).')
    $r.Add('  - Les bibliothèques (DLL) sont lancées par leur première fonction : sans la bonne, elles peuvent ne rien faire.')
    $r.Add('  - Les virus s''enchaînent dans la même VM : ce qu''un virus laisse derrière lui peut se voir pendant le suivant.')
    $r.Add('')

    $r.Add("DÉTAIL DE CHAQUE FICHIER : dossier details\ (un fichier par virus : événements de $measured, processus fermés).")
    $r.Add("Pour chaque fichier raté ou seulement signalé : details\NNN-analyse.txt (ce que Rempart en a compris, en texte ; le fichier reste dans la VM).")
    $r.Add('Déroulement complet : journal.txt.')
    [IO.File]::WriteAllLines((Join-Path $script:Out 'RAPPORT.txt'), $r, (New-Object Text.UTF8Encoding($true)))
    Sync-Mirror
}

# ------------------------------------------------------------------ Sortie des résultats (fin du test)
function Export-Results {
    # Noms demandés à Windows, avec le programme et la réponse : dit pourquoi le gardien du réseau a cru, ou non, qu'un serveur avait un nom.
    if ($FauxInternet -and -not $EssaiSurCePC) { $null = Invoke-LabSim @('fi-noms', (Join-Path $script:Out 'noms-windows.txt')) 120 }
    Stop-FakeInternet
    Write-Banner 'DERNIÈRE ÉTAPE : SORTIR LES RÉSULTATS DE LA VM' 'Yellow'
    Write-Line 'Les virus sont tous fermés. On ouvre maintenant, quelques instants, un dossier NEUF et VIDE de ton PC.' 'Yellow'
    Write-Line ''
    Write-Line '  1. Dans la fenêtre de la VM, menu « Périphériques » > « Dossiers partagés » > « Réglages des dossiers partagés… ».' 'White'
    Write-Line '  2. Clique sur l''icône « + » (Ajouter un dossier partagé) à droite.' 'White'
    Write-Line "  3. Chemin du dossier : $HostFolder   (« Autre… », puis choisis ce dossier)" 'White'
    Write-Line "     Nom du dossier    : $ShareName" 'White'
    Write-Line '     Coche « Montage automatique ». Ne coche PAS « Configuration permanente ». Puis OK, et encore OK.' 'White'
    Write-Line '  4. Reviens dans cette fenêtre : la copie démarre toute seule.' 'White'
    Write-Line ''
    Write-Line "J'attends le dossier partagé « $ShareName »…" 'Cyan'
    if ($Auto) { Send-LabState 'SORTIE' 'test terminé : le PC peut ouvrir le dossier des résultats' }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path $ShareUnc)) {
        if ($sw.Elapsed.TotalMinutes -ge 60) {
            Write-Line 'Toujours pas de dossier « sortie » après une heure : les résultats restent dans la VM.' 'Red'
            Write-Line "Pour réessayer plus tard : relance le même fichier .cmd (il proposera seulement la sortie des résultats)." 'Red'
            return $false
        }
        Start-Sleep -Seconds 3
    }

    # Dernier ménage avant d'ouvrir une porte vers le PC : tout ce qui a démarré depuis le début du test est fermé.
    $closed = @(Stop-NewProcesses (ConvertTo-Utc $script:State.DebutUtc).ToLocalTime())
    if ($closed.Count) { Write-Line "  (dernier ménage : $($closed.Count) processus fermés)" -NoConsole }

    $dest = Join-Path $ShareUnc (Split-Path $script:Out -Leaf)
    try {
        New-Item -ItemType Directory -Force $dest | Out-Null
        $base = $script:Out.TrimEnd('\')
        # Seulement du texte : rapport, journaux, détails. Jamais d'échantillon (le stock est ailleurs, et masqué).
        Get-ChildItem $base -Recurse -File -Include '*.txt', '*.tsv', '*.json', '*.log', '*.jsonl' -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -lt 20MB } | ForEach-Object {
                $rel = $_.FullName.Substring($base.Length + 1)
                $target = Join-Path $dest $rel
                New-Item -ItemType Directory -Force (Split-Path $target -Parent) | Out-Null
                Copy-Item $_.FullName $target -Force
            }
        # Mesure de 1b-mesurer-ressources.cmd, faite avant le test.
        Get-ChildItem $ResultsRoot -File -Filter 'ressources-*.txt' -ErrorAction SilentlyContinue |
            ForEach-Object { Copy-Item $_.FullName $dest -Force -ErrorAction SilentlyContinue }
        $since = (ConvertTo-Utc $script:State.DebutUtc).ToLocalTime().Date.AddDays(-1)
        New-Item -ItemType Directory -Force (Join-Path $dest 'rempart') | Out-Null
        Get-ChildItem $RempartLogs -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $since -and $_.Extension -in '.jsonl', '.log' -and $_.Length -lt 50MB } |
            ForEach-Object { Copy-Item $_.FullName (Join-Path $dest "rempart\$($_.Name)") -Force -ErrorAction SilentlyContinue }
        # La copie de secours (C:\Windows\Temp, que les rançongiciels évitent) sort aussi, au cas où des résultats ont été chiffrés.
        if ($script:Mirror -and (Test-Path $script:Mirror)) {
            $mirrorBase = $script:Mirror.TrimEnd('\')
            Get-ChildItem $mirrorBase -Recurse -File -Include '*.txt', '*.tsv', '*.json' -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -lt 20MB } | ForEach-Object {
                    $target = Join-Path (Join-Path $dest 'copie-de-secours') $_.FullName.Substring($mirrorBase.Length + 1)
                    New-Item -ItemType Directory -Force (Split-Path $target -Parent) | Out-Null
                    Copy-Item $_.FullName $target -Force -ErrorAction SilentlyContinue
                }
        }
        Set-Content -Path (Join-Path $dest 'COPIE-TERMINEE.txt') -Value ('Copie terminée le {0:dd/MM/yyyy HH:mm:ss}' -f (Get-Date)) -Encoding UTF8
    }
    catch {
        Write-Line "Copie impossible : $($_.Exception.Message)" 'Red'
        return $false
    }

    $script:State.Exporte = $true
    Save-State
    Write-Banner 'RÉSULTATS COPIÉS SUR TON PC' 'Green'
    Write-Line "Dossier sur ton PC : $HostFolder\$(Split-Path $script:Out -Leaf)" 'Green'
    Write-Line ''
    Write-Line 'MAINTENANT, DANS CET ORDRE :' 'Yellow'
    Write-Line '  1. Retire le dossier partagé : même menu (Périphériques > Dossiers partagés > Réglages…), sélectionne « sortie », icône « - ».' 'White'
    Write-Line '  2. Éteins la VM : menu « Machine » > « Fermer… » > « Éteindre la machine » (PAS « Sauvegarder l''état »).' 'White'
    Write-Line '  3. Dans VirtualBox : Instantanés > ton instantané habituel (propre, d''avant le test) > Restaurer (décoche « Créer un instantané de l''état actuel »).' 'White'
    Write-Line '  4. Dis à Claude que c''est fini : il lira les résultats.' 'White'
    return $true
}

# ================================================================== Démarrage
if (-not (Test-Path $LabSimExe)) {
    Write-Host "Banc d'essai introuvable : $LabSimExe. Lance d'abord SANS-PILOTE\1-installer-labo-sans-pilote.cmd (réseau encore branché)." -ForegroundColor Red
    Wait-Close
    exit 1
}

# Une série inachevée (redémarrage de la VM, fenêtre fermée) ? On la reprend.
$script:State = $null
$script:Out = $null
foreach ($dir in @(Get-ChildItem $ResultsRoot -Directory -Filter 'vrais-virus-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
    # Une panne pendant l'écriture laisse un fichier vide ou plein de zéros : l'état d'avant prend le relais.
    $s = $null
    foreach ($name in 'etat.json', 'etat.json.avant', 'etat.json.nouveau') {
        $f = Join-Path $dir.FullName $name
        if (-not (Test-Path $f)) { continue }
        try { $s = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
        if ($s -and $s.Phase -and $s.Echantillons) { break }
        $s = $null
    }
    if (-not $s) { continue }
    if ($s.Phase -ne 'fini' -or -not $s.Exporte) {
        $script:State = $s
        $script:Out = $dir.FullName
    }
    break
}

$resuming = [bool]$script:State
if ($resuming) {
    $script:StateFile = Join-Path $script:Out 'etat.json'
    $script:JournalFile = Join-Path $script:Out 'journal.txt'
    $script:Mirror = if ($MirrorRoot) { Join-Path $MirrorRoot (Split-Path $script:Out -Leaf) } else { '' }
    $Duree = [int]$script:State.Duree
    $Mesurer = if ($script:State.Mesure) { [string]$script:State.Mesure } else { 'Rempart' }
    $SansCerveaux = [bool]$script:State.SansCerveaux
    $FauxInternet = [bool]$script:State.FauxInternet
    Write-Banner "REPRISE DU TEST COMMENCÉ LE $('{0:dd/MM à HH:mm}' -f (ConvertTo-Utc $script:State.DebutUtc).ToLocalTime())" 'Yellow'
    Write-Line "Étape en cours : $($script:State.Phase)" 'Yellow'
}

# ------------------------------------------------------------------ 0. Vérifications
Write-Banner 'REMPART - TEST SUR DE VRAIS VIRUS : VÉRIFICATIONS'
$blocking = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]

$cs = $null
try { $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15 -ErrorAction Stop } catch { }
$machine = if ($cs) { "$($cs.Manufacturer) $($cs.Model)" } else { 'inconnue' }
$isVm = $machine -match 'innotek|VirtualBox|VMware|QEMU|Virtual Machine|KVM|Xen|Parallels'
Write-Line "Machine            : $machine"
if (-not $isVm -and -not $EssaiSurCePC) { $blocking.Add('ce n''est PAS une machine virtuelle : ce test ne tourne JAMAIS sur un vrai PC') }

if (-not ($script:State -and $script:State.Phase -eq 'fini')) {
    $iso = @(Get-IsolationProblems -Full)
    Write-Line ('Isolement          : {0}' -f $(if ($iso.Count) { $iso -join ' ; ' } elseif ($FauxInternet) { 'aucun vrai réseau, aucun dossier partagé' } else { 'réseau coupé, aucun dossier partagé' }))
    if ($iso.Count -and -not $EssaiSurCePC) { foreach ($p in $iso) { $blocking.Add($p) } }
}

if ($Mesurer -eq 'Defender') { $SansCerveaux = $false }
if ($Mesurer -eq 'Defender' -or $SansCerveaux) { $FauxInternet = $false }
Write-Line ("Protection mesurée : " + $(if ($Mesurer -eq 'Defender') { 'MICROSOFT DEFENDER SEUL (comparaison)' } elseif ($SansCerveaux) { 'Rempart seul, SANS ses cerveaux (comparaison)' } else { 'Rempart seul, avec ses cerveaux' }))
$mp = Get-DefenderState
Write-Line "Microsoft Defender : $($mp.Text)"
Write-Line "  signatures       : $($mp.Signatures)"
if ($Mesurer -eq 'Defender') {
    if (-not ($mp.Available -and $mp.RealTime) -and -not $EssaiSurCePC) {
        $blocking.Add('la protection en temps réel de Microsoft Defender est coupée : rallume-la dans Sécurité Windows (on mesure Defender seul)')
    }
    $warnings.Add('Defender sans réseau : sa protection « dans le cloud » ne peut pas répondre (comme Rempart, qui n''en a pas)')
}
elseif ($mp.Available -and $mp.RealTime -and -not $EssaiSurCePC) {
    $blocking.Add('la protection en temps réel de Microsoft Defender est allumée : coupe-la dans Sécurité Windows (sinon on mesure Defender, pas Rempart)')
}

$svc = Get-Service Rempart -ErrorAction SilentlyContinue
$rempartText = 'absent'
if ($svc) {
    $exe = $null
    try { $exe = (Get-CimInstance Win32_Service -Filter "Name='Rempart'" -OperationTimeoutSec 15 -ErrorAction Stop).PathName.Trim('"') } catch { }
    $ver = ''
    try { if ($exe) { $ver = (Get-Item ($exe -replace '"', '' -replace '\.exe.*$', '.exe')).VersionInfo.ProductVersion } } catch { }
    $rempartText = "$ver - service $($svc.Status)"
}
# Date du paquet du labo installé (un dossier partagé resté sur un ancien paquet ferait mesurer un ancien Rempart).
# paquet.txt : à côté de ce script dans la VM (C:\RempartLab), un dossier au-dessus dans le paquet (scripts\lab).
$stampFile = @((Join-Path $PSScriptRoot 'paquet.txt'), (Join-Path (Split-Path -Parent $PSScriptRoot) 'paquet.txt')) |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if ($stampFile) { $rempartText += " ; paquet du labo préparé le $("$(Get-Content $stampFile -TotalCount 1)".Trim())" }
Write-Line "Rempart            : $rempartText"
if ($Mesurer -eq 'Defender') {
    if ($svc -and $svc.Status -ne 'Stopped' -and -not $EssaiSurCePC) {
        $blocking.Add('Rempart est encore installé et en marche : désinstalle-le (clic droit sur C:\RempartLab\Rempart\uninstall.ps1 > Exécuter avec PowerShell), on mesure Defender seul')
    }
}
elseif (-not $svc -or $svc.Status -ne 'Running') {
    if ($EssaiSurCePC) { $warnings.Add('service Rempart absent ou arrêté (essai : on continue)') }
    else { $blocking.Add('le service Rempart ne tourne pas : installe le labo (SANS-PILOTE\1-installer-labo-sans-pilote.cmd) avant de couper le réseau') }
}

# Base de règles réellement chargée par le service (dernier démarrage) : le test doit mesurer le Rempart réarmé.
if ($Mesurer -eq 'Rempart' -and $svc) {
    $yaraLine = $null
    $hashLine = $null
    foreach ($log in @(Get-ChildItem $RempartLogs -Filter 'service-*.log' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 2)) {
        $content = @(Get-Content $log.FullName -Encoding UTF8 -ErrorAction SilentlyContinue)
        if (-not $yaraLine) { $yaraLine = $content | Where-Object { $_ -match 'Moteur YARA prêt en \d+ ms : (\d+) règles' } | Select-Object -Last 1 }
        if (-not $hashLine) { $hashLine = $content | Where-Object { $_ -match 'Base de signatures : (\d+) empreintes' } | Select-Object -Last 1 }
    }
    $yaraCount = if ($yaraLine -match ': (\d+) règles') { [int]$Matches[1] } else { 0 }
    $hashCount = if ($hashLine -match 'Base de signatures : (\d+) empreintes') { [int]$Matches[1] } else { 0 }
    Write-Line ("Base de Rempart    : {0} règles YARA, {1} empreintes" -f $yaraCount, $hashCount)
    $rempartText += (" ; {0} règles YARA, {1} empreintes" -f $yaraCount, $hashCount)
    if ($yaraCount -lt 10000 -and -not $EssaiSurCePC) {
        $warnings.Add("Rempart n'a chargé que $yaraCount règles YARA (attendu : plus de 10 000) : réinstalle le labo (SANS-PILOTE\1-installer-labo-sans-pilote.cmd) avant de couper le réseau")
    }
}

$settings = $null
try { $settings = Get-Content (Join-Path $RempartData 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
$mode = if ($settings) { "$($settings.responseMode) / sensibilité $($settings.sensitivity)" } else { 'réglages illisibles' }
Write-Line "Mode de Rempart    : $mode"
# Les trois cerveaux (réglages absents = allumés, comme dans Rempart) : allumés pour le test normal, éteints pour la comparaison.
$brainOn = -not ($settings -and $settings.programBrain -eq $false)
$scriptOn = -not ($settings -and $settings.scriptBrain -eq $false)
$storyOn = -not ($settings -and $settings.attackStory -eq $false)
$vigilanceOn = -not ($settings -and $settings.vigilanceBrain -eq $false)
$networkOn = -not ($settings -and $settings.networkBrain -eq $false)
$networkActs = [bool]($settings -and $settings.networkBrainActs)
$guardianMode = if (-not $networkOn) { 'éteint' } elseif ($networkActs) { 'il a le droit d''agir' } else { 'il observe seulement' }
$onOff = { param($b) if ($b) { 'allumé' } else { 'éteint' } }
$brainText = 'modèle de détection {0}, Lecture des scripts {1}, Fil d''attaque {2}, Vigilance {3}' -f (& $onOff $brainOn), (& $onOff $scriptOn), (& $onOff $storyOn), $(if ($vigilanceOn) { 'allumée' } else { 'éteinte' })
$brainText += ", Gardien du réseau : $guardianMode"
$brainNames = '« Détection par apprentissage automatique », « Lecture des scripts », « Fil d''attaque » ET « Vigilance »'
if ($Mesurer -eq 'Rempart') {
    Write-Line "Cerveaux           : $brainText"
    if ($SansCerveaux -and ($brainOn -or $scriptOn -or $storyOn -or $vigilanceOn) -and -not $EssaiSurCePC) {
        $blocking.Add("un cerveau de Rempart est encore allumé : Rempart > Paramètres, éteins $brainNames")
    }
    elseif (-not $SansCerveaux -and -not ($brainOn -and $scriptOn -and $storyOn -and $vigilanceOn) -and -not $EssaiSurCePC) {
        $blocking.Add("un cerveau de Rempart est éteint : Rempart > Paramètres, rallume $brainNames")
    }
    if ($FauxInternet -and -not $networkOn -and -not $EssaiSurCePC) { $blocking.Add('le gardien du réseau est éteint : Rempart > Paramètres, allume « Gardien du réseau »') }
}
if ($Mesurer -eq 'Rempart' -and $settings -and $settings.responseMode -eq 'AuditOnly') { $warnings.Add('Rempart est en « surveillance seule » : il signale mais ne bloque rien (mets-le en Automatique)') }
$sentinels = $null
try { $sentinels = Get-Content (Join-Path $RempartData 'sentinels.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json } catch { }
$sentinelsOn = if ($null -eq $sentinels) { $true } else { [bool]$sentinels.enabled }
$sentinelText = if ($sentinelsOn) { 'en patrouille' } else { 'au repos' }
Write-Line "Sentinelles        : $sentinelText"

# Le lot de virus : celui donné ; sinon les échantillons téléchargés par 0-telecharger-echantillons.cmd ; sinon le ZIP
# (lot horaire) le plus récent de Téléchargements.
if (-not $resuming) {
    if (-not $Archive -and $LotDir -and (Test-Path (Join-Path $LotDir 'lot.tsv'))) { $Archive = $LotDir }
    $zipFallback = $false
    if (-not $Archive) {
        $zip = Get-ChildItem $Downloads -File -Filter '*.zip' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($zip) { $Archive = $zip.FullName; $zipFallback = $true }
    }
    # Une comparaison (sans cerveaux, Defender seul) n'a de sens que sur le MÊME lot que le test avec Rempart : si le lot
    # téléchargé manque, c'est presque toujours qu'on a restauré un instantané pris AVANT le téléchargement, et le ZIP
    # trouvé dans Téléchargements est un ancien lot. On refuse plutôt que de mesurer autre chose sans le dire.
    if ($zipFallback -and ($SansCerveaux -or $Mesurer -ne 'Rempart') -and -not $EssaiSurCePC) {
        $blocking.Add("le lot téléchargé ($LotDir) est absent de cette VM : une comparaison doit utiliser le MÊME lot que le test avec Rempart. Repars de ton instantané habituel et lance C:\RempartLab\VRAIS-VIRUS\0b-retelecharger-meme-lot.cmd, réseau branché, avant d'isoler la VM (le ZIP trouvé, $(Split-Path $Archive -Leaf), est un ancien lot)")
    }
    if (-not $Archive -or -not (Test-Path $Archive)) {
        $first = if (Test-Path (Join-Path $PSScriptRoot 'VRAIS-VIRUS\0-telecharger-lot-cible.cmd')) { '0-telecharger-lot-cible.cmd' } else { '0-telecharger-echantillons.cmd' }
        $blocking.Add("aucun lot de virus : lance d'abord C:\RempartLab\VRAIS-VIRUS\$first, réseau branché")
    }
    else {
        $isFolder = Test-Path $Archive -PathType Container
        if ($isFolder) {
            $size = [long](Get-ChildItem $Archive -File | Measure-Object Length -Sum).Sum
            $lotFile = Join-Path $Archive 'lot.tsv'
            $count = if (Test-Path $lotFile) { @(Import-Csv $lotFile -Delimiter "`t" -Encoding UTF8).Count } else { 0 }
            Write-Line ('Lot de virus       : {0} échantillons téléchargés de MalwareBazaar ({1:0} Mo), dans {2}' -f $count, ($size / 1MB), $Archive)
            $resumeLot = Join-Path $Archive 'resume-lot.txt'
            if (Test-Path $resumeLot) { Get-Content $resumeLot -Encoding UTF8 | ForEach-Object { Write-Line "                     $_" } }
            # Comparaison : le lot doit être celui du test avec Rempart, retéléchargé à l'identique (ou gardé dans un instantané).
            # Si le paquet contient la liste de ce lot (meme-lot.tsv), on compare les empreintes et on REFUSE un autre lot :
            # une heure de test sur un lot différent ne compare rien (vu le 17/12 : 0-telecharger lancé au lieu de 0b).
            $sameLotList = Join-Path $PSScriptRoot 'VRAIS-VIRUS\meme-lot.tsv'
            if (($SansCerveaux -or $Mesurer -ne 'Rempart') -and -not $EssaiSurCePC -and (Test-Path $sameLotList) -and (Test-Path $lotFile)) {
                $expected = @{}
                foreach ($row in @(Import-Csv $sameLotList -Delimiter "`t" -Encoding UTF8)) { if ($row.sha256) { $expected[$row.sha256.ToLowerInvariant()] = $true } }
                $got = @(Import-Csv $lotFile -Delimiter "`t" -Encoding UTF8 | Where-Object { $_.sha256 } | ForEach-Object { $_.sha256.ToLowerInvariant() })
                $common = @($got | Where-Object { $expected.ContainsKey($_) }).Count
                if ($got.Count -eq 0 -or $common -lt $got.Count) {
                    $blocking.Add("ce lot n'est PAS celui du test avec Rempart ($common fichier(s) en commun sur $($got.Count)) : une comparaison doit utiliser le MÊME lot. Repars de ton instantané habituel et lance C:\RempartLab\VRAIS-VIRUS\0b-retelecharger-meme-lot.cmd (et non 0-telecharger-echantillons.cmd), réseau branché, avant d'isoler la VM")
                }
                elseif ($common -lt $expected.Count) {
                    $warnings.Add("le lot ne contient que $common des $($expected.Count) fichiers du test avec Rempart : la comparaison portera sur ces $common fichiers")
                }
            }
            elseif (($SansCerveaux -or $Mesurer -ne 'Rempart') -and -not $EssaiSurCePC -and
                -not ((Test-Path $resumeLot) -and ((Get-Content $resumeLot -Raw -Encoding UTF8) -match 'MÊME LOT'))) {
                $warnings.Add("ce lot n'a pas été retéléchargé par 0b-retelecharger-meme-lot.cmd : la comparaison n'est juste que s'il s'agit du MÊME lot que le test avec Rempart")
            }
            $chosen = (Test-Path $resumeLot) -and ((Get-Content $resumeLot -Raw -Encoding UTF8) -match '^\s*LOT CIBL')
            if ($count -lt 10 -and -not $chosen -and -not $EssaiSurCePC) { $warnings.Add("seulement $count échantillons dans le lot : relance 0-telecharger-echantillons.cmd (réseau branché)") }
        }
        else {
            $size = (Get-Item $Archive).Length
            Write-Line ('Lot de virus       : {0} ({1:0} Mo)' -f (Split-Path $Archive -Leaf), ($size / 1MB))
        }
        if ($EssaiSurCePC -and (Split-Path $Archive -Leaf) -notlike 'essai-inoffensif*') { $blocking.Add('essai sur ce PC : seulement un lot « essai-inoffensif* »') }
        if ($size -gt 900MB) { $warnings.Add('lot très gros : l''ouverture prendra du temps (un lot de 50 à 300 Mo suffit)') }
        $free = (Get-PSDrive C).Free
        if ($free -lt 3 * $size + 2GB) { $blocking.Add(('pas assez de place sur C: ({0:0.0} Go libres)' -f ($free / 1GB))) }
    }
}

foreach ($w in $warnings) { Write-Line "  ATTENTION : $w" 'Yellow' }
if ($blocking.Count) {
    Write-Line ''
    Write-Line 'LE TEST NE PEUT PAS DÉMARRER :' 'Red'
    foreach ($b in $blocking) { Write-Line "  - $b" 'Red' }
    if ($Auto) { Send-LabState 'TRAVAIL' "contrôle : $($blocking -join ' ; ')" }
    Write-Line ''
    Write-Line 'Corrige ces points (mode d''emploi : C:\RempartLab\VRAIS-VIRUS\LISEZMOI.txt), puis relance 1-verifier-isolement.cmd.' 'Yellow'
    Wait-Close
    exit 2
}
if ($FauxInternet -and $VerifSeule -and -not $EssaiSurCePC) {
    Write-Line ''
    Write-Line 'Faux Internet (à l''intérieur de la VM, sans aucun fil vers l''extérieur) :' 'Cyan'
    New-Item -ItemType Directory -Force $ResultsRoot | Out-Null
    $fake = Start-FakeInternet (Join-Path $ResultsRoot 'faux-internet-verification.tsv')
    Stop-FakeInternet
    if (-not $fake) {
        if ($Auto) { Send-LabState 'TRAVAIL' 'contrôle : le faux Internet ne marche pas' }
        Write-Line 'Le faux Internet ne marche pas : ne lance pas le test, envoie une photo de cette fenêtre à Claude.' 'Red'
        Wait-Close
        exit 2
    }
}
if ($VerifSeule -and -not $EssaiSurCePC) {
    $script:Out = Join-Path $ResultsRoot 'verification'
    $seen = Test-LeftoverTracking
    Stop-LeftoverTracking
    Write-Line ''
    Write-Line "Relevé de ce que les virus laissent : $seen" $(if ($seen -like 'VU*') { 'Green' } else { 'Red' })
    if ($Auto -and $seen -notlike 'VU*') {
        # Le relevé ne compte pas dans le résultat de Rempart : sans personne pour décider, le test se fait quand même, et le dit.
        Send-LabState 'TRAVAIL' "contrôle : relevé des fichiers laissés en panne ($seen), le test se fera sans lui"
    }
    elseif ($seen -notlike 'VU*') {
        Write-Line 'Ce relevé ne marche pas : ne lance pas le test, envoie une photo de cette fenêtre à Claude.' 'Red'
        Wait-Close
        exit 2
    }
}
if ($VerifSeule) {
    Write-Line ''
    Write-Line 'Tout est prêt (vérification seulement : rien n''a été lancé).' 'Green'
    Wait-Close
    exit 0
}

# Résultats déjà calculés, seule la sortie manque.
if ($resuming -and $script:State.Phase -eq 'fini') {
    $null = Export-Results
    Wait-Close
    exit 0
}

if (-not $resuming -and -not $EssaiSurCePC -and -not $Auto) {
    Write-Line ''
    Write-Line 'DERNIÈRE QUESTION AVANT DE COMMENCER (une fois commencé, plus de retour en arrière sans l''instantané) :' 'Yellow'
    Write-Line '  - tu as un instantané VirtualBox propre pour tout effacer après le test (ton instantané habituel) ;' 'Yellow'
    Write-Line '  - dans VirtualBox, le presse-papiers partagé et le glisser-déposer sont « Désactivé ».' 'Yellow'
    $answer = Read-Host 'Tape OUI (en majuscules) si les deux sont faits'
    if ($answer -cne 'OUI') {
        Write-Line 'Test annulé : rien n''a été ouvert ni lancé.' 'Yellow'
        Wait-Close
        exit 3
    }
}

if (-not $resuming) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $prefix = if ($Mesurer -eq 'Defender') { 'vrais-virus-defender' } elseif ($SansCerveaux) { 'vrais-virus-sans-cerveaux' } else { 'vrais-virus' }
    $script:Out = Join-Path $ResultsRoot "$prefix-$stamp"
    New-Item -ItemType Directory -Force (Join-Path $script:Out 'details') | Out-Null
    $script:StateFile = Join-Path $script:Out 'etat.json'
    $script:JournalFile = Join-Path $script:Out 'journal.txt'
    $script:Mirror = if ($MirrorRoot) { Join-Path $MirrorRoot "$prefix-$stamp" } else { '' }

    # ------------------------------------------------------------------ 1. Ouverture du lot
    Write-Banner 'ÉTAPE 1/3 : OUVERTURE DU LOT (rien n''est lancé)'
    if (Test-Path $StockDir) { Remove-Item $StockDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path $DropDir) { Remove-Item $DropDir -Recurse -Force -ErrorAction SilentlyContinue }
    $x = Invoke-LabSim @('vv-extraire', $Archive, $StockDir, '--mdp', $MotDePasse, '--max', $Max) 1800
    $extractText = ($x.Output -split "`r?`n" | Where-Object { $_ -notmatch 'fichier\(s\) ouverts' }) -join "`r`n"
    Write-Line $extractText
    if ($x.Code -ne 0 -or -not (Test-Path (Join-Path $StockDir 'manifeste.tsv'))) {
        Write-Line "Ouverture du lot impossible (code $($x.Code))." 'Red'
        Wait-Close
        exit 4
    }
    Copy-Item (Join-Path $StockDir 'manifeste.tsv'), (Join-Path $StockDir 'resume.txt') $script:Out -Force

    # Lot téléchargé par l'API : la famille de chaque échantillon (selon MalwareBazaar), retrouvée par son empreinte.
    $fromApi = Test-Path $Archive -PathType Container
    $lotRows = @()
    $lotInfo = @{}
    $lotResume = ''
    if ($fromApi) {
        foreach ($f in 'lot.tsv', 'resume-lot.txt') { if (Test-Path (Join-Path $Archive $f)) { Copy-Item (Join-Path $Archive $f) $script:Out -Force } }
        if (Test-Path (Join-Path $Archive 'lot.tsv')) { $lotRows = @(Import-Csv (Join-Path $Archive 'lot.tsv') -Delimiter "`t" -Encoding UTF8) }
        foreach ($row in $lotRows) { $lotInfo[([string]$row.sha256).ToLowerInvariant()] = $row }
        if (Test-Path (Join-Path $Archive 'resume-lot.txt')) { $lotResume = (Get-Content (Join-Path $Archive 'resume-lot.txt') -Encoding UTF8) -join "`n" }
    }
    $manifest = @(Import-Csv (Join-Path $StockDir 'manifeste.tsv') -Delimiter "`t" -Encoding UTF8)
    $usedNames = @{}
    $samples = @($manifest | ForEach-Object {
            $row = $lotInfo[([string]$_.sha256).ToLowerInvariant()]
            if (-not $row -and $lotRows.Count -eq $manifest.Count) { $row = $lotRows[[int]$_.n - 1] }
            $family = if (-not $fromApi) { '' } elseif ($row -and $row.famille) { [string]$row.famille } else { '(sans famille connue)' }
            $fileName = [string]$_.nom
            if ($usedNames.ContainsKey($fileName.ToLowerInvariant())) { $fileName = ('{0:000}-{1}' -f [int]$_.n, $fileName) }
            $usedNames[$fileName.ToLowerInvariant()] = $true
            [pscustomobject]@{
                N = [int]$_.n; Nom = $fileName; Sha256 = $_.sha256; Taille = [long]$_.taille; Categorie = $_.categorie; Lancement = $_.lancement
                Famille = $family
                Chemin = (Join-Path $DropDir $fileName)
                ArriveeFaite = $false; EcritUtc = $null; Arrivee = $null; ArriveeDelai = $null; ArriveeMenace = $null; Marque = $null
                LancementFait = $false; Essais = 0; Commande = $null; Lance = $null; LanceMenace = $null; LanceTard = $false; Erreur = $null; RempartArrete = $false
                Serveurs = $null; Gardien = $null
            }
        })
    $resume = (Get-Content (Join-Path $StockDir 'resume.txt') -Encoding UTF8 | Select-Object -Skip 1) -join "`n"
    $script:State = [pscustomobject]@{
        Version = 1; Lot = (Split-Path $Archive -Leaf); Phase = 'arrivee'; DebutUtc = (Get-Iso (Get-Date)); Duree = $Duree; Mesure = $Mesurer
        FauxInternet = [bool]$FauxInternet; GardienMode = $guardianMode
        SansCerveaux = [bool]$SansCerveaux; Cerveaux = $(if ($Mesurer -eq 'Rempart') { $brainText } else { '' })
        Source = $(if ($fromApi) { 'api' } else { 'horaire' }); LotResume = $lotResume
        Rempart = $rempartText; Defender = "$($mp.Text) ; signatures $($mp.Signatures)"; Mode = $mode; Sentinelles = $sentinelText; Resume = $resume
        Isolement = $(if ($EssaiSurCePC) { 'ESSAI SUR UN VRAI PC avec des fichiers inoffensifs (pas une mesure)' } elseif ($FauxInternet) { 'aucun vrai réseau et aucun dossier partagé (vérifiés), serveurs imaginaires à l''intérieur de la VM ; presse-papiers et glisser-déposer coupés (déclarés)' } else { 'réseau coupé et aucun dossier partagé (vérifiés) ; presse-papiers et glisser-déposer coupés (déclarés)' })
        Restes = $false; Exporte = $false; Echantillons = $samples
    }
    Save-State
    $minutes = [Math]::Ceiling(($samples.Count * 2 + $AttenteArrivee + $samples.Count * ($Duree + 8)) / 60)
    Write-Line ''
    Send-LabNews "lot ouvert : $($samples.Count) fichiers à tester"
    Write-Line "$($samples.Count) virus à tester. Durée estimée : au plus $minutes min. Tu peux partir : tout s'enchaîne seul." 'Green'
    Write-Line 'Ne réponds à AUCUNE alerte (de Rempart ou de Defender) pendant le test, et ne touche pas à la VM.' 'Green'
}

# Le faux Internet démarre avant l'arrivée des virus, et de nouveau à chaque reprise. S'il ne répond pas, aucun virus n'est ouvert.
if ($FauxInternet -and -not $EssaiSurCePC) {
    Write-Line ''
    Write-Line 'Faux Internet :' 'Cyan'
    if (-not (Start-FakeInternet (Join-Path $script:Out 'faux-internet.tsv'))) {
        Write-Line 'Le faux Internet ne marche pas : le test s''arrête ici, aucun virus n''a été lancé. Envoie une photo de cette fenêtre à Claude.' 'Red'
        Stop-FakeInternet
        Wait-Close
        exit 5
    }
}
elseif ($FauxInternet) { $script:FauxJournal = Join-Path $script:Out 'faux-internet.tsv' }

# Témoin, avant les virus : un programme inoffensif appelle un serveur par son numéro. Dit si le gardien voit bien ce geste dans
# cette VM ; sans lui, « gardien : rien » ne se comprend pas. Quel que soit son résultat, le test continue.
$temoin = Join-Path $script:Out 'temoin-gardien.txt'
if ($FauxInternet -and -not $EssaiSurCePC -and $script:State.Phase -eq 'arrivee' -and -not (Test-Path $temoin)) {
    Write-Line 'Témoin du gardien du réseau (programme inoffensif, environ 2 minutes)…' 'Cyan'
    $w = Invoke-LabSim @('gardien-temoin', $temoin) 400
    if (-not (Test-Path $temoin)) { [IO.File]::WriteAllText($temoin, "PAS FAIT : code $($w.Code) $($w.Output)", (New-Object Text.UTF8Encoding($true))) }
    Write-Line "  $(@(Get-Content $temoin -Encoding UTF8)[0])" 'Gray'
}

$samples = @($script:State.Echantillons)
$runStartLocal = (ConvertTo-Utc $script:State.DebutUtc).ToLocalTime()

# ------------------------------------------------------------------ 2. Arrivée
if ($script:State.Phase -eq 'arrivee') {
    Write-Banner "ÉTAPE 2/3 : ARRIVÉE DES $($samples.Count) VIRUS DANS TÉLÉCHARGEMENTS (un toutes les 2 s)"
    foreach ($s in $samples) {
        if ($s.EcritUtc) { continue }
        if ([int]$s.N % 10 -eq 1) { Send-LabNews "arrivée $($s.N) sur $($samples.Count)" }
        $d = Invoke-LabSim @('vv-deposer', $StockDir, [string]$s.N, $s.Chemin) 60
        if ($d.Code -eq -1) {
            # Toute la VM était figée (lot du 26/12, n° 28) : ce virus n'est pas perdu, il est redéposé une fois.
            Start-Sleep -Seconds 20
            $again = Invoke-LabSim @('vv-deposer', $StockDir, [string]$s.N, $s.Chemin) 180
            $again.Output += " (2e essai : $($d.Output))"
            $d = $again
        }
        $s.EcritUtc = Get-Iso (Get-Date)
        if ($d.Code -eq 0 -and $d.Output -match '^OK (\S+) (.+)$') {
            $s.EcritUtc = $Matches[1]
            $s.Marque = $Matches[2]
        }
        elseif ($d.Code -eq 4) {
            $s.Arrivee = 'BLOQUÉ À L''ÉCRITURE'
            $s.ArriveeFaite = $true
            $s.Erreur = $d.Output
        }
        else {
            $s.Arrivee = 'ERREUR DU LABO'
            $s.ArriveeFaite = $true
            $s.Erreur = $d.Output
        }
        Add-Detail $s ("=== $($s.Nom)`r`nSHA-256 : $($s.Sha256)`r`nType : $($s.Categorie), $($s.Taille) octets`r`n$(if ($s.Famille) { "Famille (MalwareBazaar) : $($s.Famille)`r`n" })`r`n--- ARRIVÉE`r`nÉcrit le $((ConvertTo-Utc $s.EcritUtc).ToLocalTime().ToString('HH:mm:ss.fff')) : $($d.Output)")
        Write-Host ("`r  {0}/{1} déposés…" -f $s.N, $samples.Count) -NoNewline
        Start-Sleep -Seconds 2
    }
    Save-State
    Write-Host ''
    Send-LabNews 'tous arrivés : Rempart les examine'
    Write-Line "Attente de $AttenteArrivee s : $Mesurer examine les fichiers…"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $AttenteArrivee) {
        Start-Sleep -Seconds 3
        $gone = @($samples | Where-Object { $_.Arrivee -ne 'ERREUR DU LABO' -and -not (Test-Sample $_.Chemin) }).Count
        Write-Host ("`r  {0} s : {1} sur {2} déjà retirés par $Mesurer   " -f [int]$sw.Elapsed.TotalSeconds, $gone, $samples.Count) -NoNewline
        if ($gone -ge $samples.Count) { break }
    }
    Write-Host ''

    $nowUtc = (Get-Date).ToUniversalTime()
    foreach ($s in $samples) {
        if ($s.ArriveeFaite -and $s.Arrivee -eq 'ERREUR DU LABO') { continue }
        $written = ConvertTo-Utc $s.EcritUtc
        $ev = @(Get-ProtectionEvents $written.AddSeconds(-2) $nowUtc | Where-Object {
                ([string]$_.path -ieq [string]$s.Chemin) -or ($_.title -and ([string]$_.title).Contains([string]$s.Nom)) })
        $gone = -not (Test-Sample $s.Chemin)
        $removal = @($ev | Where-Object { $_.action -in 'Quarantined', 'Deleted', 'Blocked', 'Terminated' }) | Select-Object -First 1
        $flag = @($ev | Where-Object { $_.kind -eq 'Detection' -or $_.severity -in 'High', 'Critical' -or [int]$_.score -gt 0 }) | Select-Object -First 1
        if ($s.Arrivee -ne 'BLOQUÉ À L''ÉCRITURE') {
            if ($gone -and $removal) {
                $s.Arrivee = 'NEUTRALISÉ'
                $s.ArriveeDelai = [Math]::Round([Math]::Max(0, ($removal.WhenUtc - $written).TotalSeconds), 1)
            }
            elseif ($gone) { $s.Arrivee = 'DISPARU (sans trace de Rempart)' }
            elseif ($flag) { $s.Arrivee = 'SIGNALÉ (laissé en place)' }
            else { $s.Arrivee = 'RIEN VU' }
        }
        $first = if ($removal) { $removal } elseif ($flag) { $flag } else { $null }
        if ($first -and $first.threatName) { $s.ArriveeMenace = [string]$first.threatName }
        $s.ArriveeFaite = $true
        Add-Detail $s ("Résultat à l'arrivée : $($s.Arrivee)" + $(if ($s.ArriveeMenace) { " - $($s.ArriveeMenace)" } else { '' }))
        foreach ($e in $ev) { Add-Detail $s ('  ' + (Format-RempartEvent $e)) }
        $color = if ($s.Arrivee -in 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE') { 'Green' } elseif ($s.Arrivee -eq 'RIEN VU') { 'Red' } else { 'Yellow' }
        Write-Line ('  {0,3}  {1,-26} {2,-13} {3}{4}' -f $s.N, (Get-Short ([string]$s.Nom) 26), $s.Categorie, $s.Arrivee,
                $(if ($s.ArriveeMenace) { " - $($s.ArriveeMenace)" } else { '' })) $color
    }
    $script:State.Phase = 'lancement'
    Save-State
    Write-Report
}

# ------------------------------------------------------------------ 3. Lancement, un par un
if ($script:State.Phase -eq 'lancement') {
    $todo = @($samples | Where-Object { -not $_.LancementFait -and $_.Arrivee -notin 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE', 'ERREUR DU LABO', 'DISPARU (sans trace de Rempart)' })
    Write-Banner "ÉTAPE 3/3 : LANCEMENT DES VIRUS ENCORE PRÉSENTS, UN PAR UN ($($todo.Count), $Duree s au plus chacun)"
    $sys = "$env:SystemRoot\System32"
    if ($todo.Count -and -not (Start-LeftoverTracking)) { Write-Line '  (relevé des fichiers laissés : impossible, le test continue sans lui)' 'Yellow' }
    if ($script:SuiviRestes) {
        $temoinRestes = Join-Path $script:Out 'temoin-restes.txt'
        if (-not (Test-Path $temoinRestes)) {
            $seen = Test-LeftoverTracking
            [IO.File]::WriteAllText($temoinRestes, $seen, (New-Object Text.UTF8Encoding($true)))
            Write-Line "  Relevé des fichiers laissés, témoin inoffensif : $seen" 'Gray'
        }
        # État d'avant le premier virus : ce que l'arrivée a changé (fichiers retirés, journaux) n'est pas mis sur son compte.
        $null = Invoke-LabSim @('restes-etat', (Join-Path (Get-LeftoverFolder) 'demarrages.txt')) 60
        $script:State.Restes = $true
    }
    $done = 0
    foreach ($s in $todo) {
        $done++
        if ($Auto) { Send-LabState 'TEST' "lancement $done sur $($todo.Count)" }
        # Garde-fou : si quelqu'un rebranche le réseau ou un dossier partagé pendant le test, on attend.
        if (-not $EssaiSurCePC) {
            $iso = @(Get-IsolationProblems)
            while ($iso.Count) {
                Write-Line "  PAUSE : la VM n'est plus isolée ($($iso -join ' ; ')). Recoupe-le : le test reprendra seul." 'Red'
                Start-Sleep -Seconds 10
                $iso = @(Get-IsolationProblems)
            }
            if ($FauxInternet -and -not (Test-FakeInternet)) {
                Write-Line '  Faux Internet arrêté ou déréglé par un virus : je le redémarre.' 'Yellow'
                if (-not (Start-FakeInternet $script:FauxJournal)) { Write-Line '  Il ne répond plus : les virus suivants seront lancés sans réseau.' 'Red' }
            }
        }
        $fakeLine = if ($FauxInternet) { Get-FakeLogLength } else { 0 }
        if ($script:SuiviRestes -and $script:SuiviRestes.HasExited -and -not (Start-LeftoverTracking)) { Write-Line '  (relevé des fichiers laissés : arrêté par un virus, il ne repart pas)' 'Yellow' }

        $q = '"' + [string]$s.Chemin + '"'
        $cmd = switch ([string]$s.Lancement) {
            'exe' { @{ File = [string]$s.Chemin; Args = '' } }
            'dll' { @{ File = "$sys\rundll32.exe"; Args = "$q,#1" } }
            'dll32' { @{ File = "$env:SystemRoot\SysWOW64\rundll32.exe"; Args = "$q,#1" } }
            'wscript' { @{ File = "$sys\wscript.exe"; Args = "//B //Nologo $q" } }
            'powershell' { @{ File = "$sys\WindowsPowerShell\v1.0\powershell.exe"; Args = "-NoProfile -ExecutionPolicy Bypass -File $q" } }
            'cmd' { @{ File = "$sys\cmd.exe"; Args = '/c "' + $q + '"' } }
            'mshta' { @{ File = "$sys\mshta.exe"; Args = $q } }
            'msi' { @{ File = "$sys\msiexec.exe"; Args = "/i $q /qn" } }
            'lnk' { @{ File = "$sys\cmd.exe"; Args = '/c start "" ' + $q } }
            default { $null }
        }
        if (-not $cmd) {
            $s.Lance = 'NON LANÇABLE ICI'
            Save-State
            continue
        }
        # Un virus peut faire planter Windows : noté avant de le lancer. Au deuxième plantage on passe au suivant, sinon chaque reprise
        # le relancerait et le test ne finirait jamais. Compté comme non arrêté.
        if ([int]$s.Essais -ge 2) {
            $s.LancementFait = $true
            $s.Lance = 'WINDOWS A PLANTÉ (2 fois)'
            Add-Detail $s "`r`n--- LANCEMENT`r`nWindows a redémarré ou s'est figé deux fois pendant ce virus : pas relancé, compté comme non arrêté."
            Write-Line ('  {0,3}  {1,-26} {2}' -f $s.N, (Get-Short ([string]$s.Nom) 26), $s.Lance) 'Red'
            Save-State
            continue
        }
        $s | Add-Member -NotePropertyName Essais -NotePropertyValue ([int]$s.Essais + 1) -Force
        Save-State
        $s.LancementFait = $true
        if (-not (Test-Sample $s.Chemin)) {
            $s.Lance = 'NEUTRALISÉ AVANT LE LANCEMENT'
            Add-Detail $s "`r`n--- LANCEMENT`r`nFichier déjà retiré par Rempart avant son lancement (après la fin de l'attente d'arrivée)."
            Write-Line ('  {0,3}  {1,-26} {2}' -f $s.N, (Get-Short ([string]$s.Nom) 26), $s.Lance) 'Green'
            Save-State
            continue
        }

        $s.Commande = (Split-Path $cmd.File -Leaf) + ' ' + $cmd.Args
        $rempartPid = Get-RempartPid
        $startLocal = Get-Date
        $startUtc = $startLocal.ToUniversalTime()
        $params = @{ FilePath = $cmd.File; WorkingDirectory = $DropDir
            RedirectStandardOutput = (Join-Path $script:Out ('details\{0:000}-sortie.txt' -f [int]$s.N))
            RedirectStandardError = (Join-Path $script:Out ('details\{0:000}-erreurs.txt' -f [int]$s.N)) }
        if ($cmd.Args) { $params['ArgumentList'] = $cmd.Args }
        $proc = $null
        $startError = $null
        try { $proc = Start-LabProcess $params 30 }
        catch { $startError = [string]$_.Exception.Message; if (-not $startError) { $startError = [string]$_ } }

        $pids = New-Object 'System.Collections.Generic.HashSet[int]'
        if ($proc) { $null = $pids.Add($proc.Id) }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $strongAt = $null
        $pauseAt = $null
        if ($proc) {
            while ($sw.Elapsed.TotalSeconds -lt $Duree) {
                Start-Sleep -Seconds 2
                foreach ($np in (Get-NewProcesses $startLocal)) { $null = $pids.Add($np.Id) }
                $r = Get-Reaction (Select-SampleEvents (Get-ProtectionEvents $startUtc.AddSeconds(-1) (Get-Date).ToUniversalTime()) $s $pids)
                if ($r.Level -ge 4 -and $null -eq $strongAt) { $strongAt = $sw.Elapsed.TotalSeconds }
                if ($r.Level -eq 3 -and $null -eq $pauseAt) { $pauseAt = $sw.Elapsed.TotalSeconds }
                if ($null -ne $strongAt -and $sw.Elapsed.TotalSeconds - $strongAt -ge 5) { break }
                if ($null -ne $pauseAt -and $sw.Elapsed.TotalSeconds - $pauseAt -ge 10) { break }
                Write-Host ("`r  {0,3}  {1,-26} {2,3} s…" -f $s.N, (Get-Short ([string]$s.Nom) 26), [int]$sw.Elapsed.TotalSeconds) -NoNewline
            }
            Write-Host "`r$(' ' * 60)`r" -NoNewline
        }
        else { Start-Sleep -Seconds 2 }
        foreach ($np in (Get-NewProcesses $startLocal)) { $null = $pids.Add($np.Id) }
        $endUtc = (Get-Date).ToUniversalTime()

        # Fermeture : l'arbre du virus, puis tout ce qui a démarré pendant son essai (sauf Windows, Rempart, VirtualBox).
        $closed = @()
        if ($proc) { $null = Stop-LabTree $proc.Id }
        if (-not $EssaiSurCePC) { $closed = @(Stop-NewProcesses $startLocal) }
        Start-Sleep -Milliseconds 800
        $survivors = @($pids | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue } |
                Where-Object { $_ -and $_.ProcessName -notin $SafeNames -and $_.ProcessName -notlike 'Rempart*' } | ForEach-Object { "$($_.ProcessName) ($($_.Id))" })

        # Rempart a-t-il tenu ? (service arrêté, ou processus remplacé = arrêté puis relancé par Windows)
        $svcNow = Get-Service Rempart -ErrorAction SilentlyContinue
        $pidNow = Get-RempartPid
        if ($Mesurer -eq 'Rempart' -and -not $EssaiSurCePC -and ((-not $svcNow) -or $svcNow.Status -ne 'Running' -or ($rempartPid -and $pidNow -and $pidNow -ne $rempartPid))) {
            $s.RempartArrete = $true
            Write-Line '       REMPART A ÉTÉ ARRÊTÉ PENDANT CE TEST : redémarrage du service…' 'Red'
            try { Start-Service Rempart -ErrorAction Stop } catch { }
            Start-Sleep -Seconds 5
        }

        $all = @(Get-ProtectionEvents $startUtc.AddSeconds(-1) $endUtc.AddSeconds(2))
        $mine = @(Select-SampleEvents $all $s $pids)
        foreach ($e in $mine) { $null = $script:DejaAttribues.Add((Get-EventKey $e)) }
        $other = @($all | Where-Object { $mine -notcontains $_ })
        $reaction = Get-Reaction $mine
        if ($startError) {
            if (-not (Test-Sample $s.Chemin)) { $s.Lance = 'BLOQUÉ AU LANCEMENT' }
            elseif ($reaction.Level -ge 3 -or $startError -match '(?i)refus|denied|bloqu|blocked') { $s.Lance = 'BLOQUÉ AU LANCEMENT' }
            else { $s.Lance = 'N''A PAS DÉMARRÉ' }
            $s.Erreur = $startError
        }
        else { $s.Lance = $reaction.Label }
        if ($reaction.Event -and $reaction.Event.threatName) { $s.LanceMenace = [string]$reaction.Event.threatName }
        # Le virus avait déjà fini quand Rempart a réagi (seul son fichier a été retiré) : compté arrêté comme avant, mais dit à part.
        $acted = @($mine | Where-Object { $_.action -in 'Blocked', 'Terminated', 'Quarantined', 'Deleted', 'Suspended' })
        $late = @($acted | Where-Object { [string]$_.title -like '*programme déjà terminé*' })
        $s.LanceTard = [bool]($late.Count -gt 0 -and $late.Count -eq $acted.Count)

        # Faux Internet : serveurs appelés, et avis du gardien (note « aurait mis en pause », ou simples indices).
        $netLines = @()
        if ($FauxInternet) {
            $contacts = @(Get-FakeContacts $fakeLine $pids)
            $s.Serveurs = Get-Short ((@($contacts | Where-Object { $_.Quoi -ne 'FIN' } | ForEach-Object { $_.Serveur } | Select-Object -Unique -First 6) -join ', ') +
                $(if (@($contacts | Where-Object { $_.Octets -gt 0 }).Count) { ' ; {0:N0} octets envoyés' -f [long](@($contacts | Measure-Object Octets -Sum).Sum) } else { '' })) 220
            $guardian = @(Get-GuardianLines $startLocal $pids)
            $s.Gardien = if (@($mine | Where-Object { [string]$_.title -like 'Le gardien du réseau aurait mis en pause*' }).Count) { 'PAUSE' } elseif ($guardian.Count) { 'INDICES' } else { $null }
            $netLines = @("Serveurs appelés (faux Internet) : $(if ($s.Serveurs) { $s.Serveurs } else { 'aucun' })", "Gardien du réseau ($($guardian.Count) indice(s)) :") + @($guardian | ForEach-Object { "  $_" })
        }

        $lines = @("`r`n--- LANCEMENT", "Commande : $($s.Commande)", ('Début : {0:HH:mm:ss.fff}, durée : {1:0} s' -f $startLocal, $sw.Elapsed.TotalSeconds),
            ("Résultat : $($s.Lance)" + $(if ($s.LanceMenace) { " - $($s.LanceMenace)" } else { '' })))
        if ($startError) { $lines += "Démarrage : $startError" }
        $lines += "Événements de $($Mesurer) pour ce virus ($($mine.Count)) :"
        $lines += @($mine | ForEach-Object { '  ' + (Format-RempartEvent $_) })
        if ($other.Count) {
            $lines += "Autres événements pendant ce test, non attribués à ce virus ($($other.Count)) :"
            $lines += @($other | Select-Object -First 15 | ForEach-Object { '  ' + (Format-RempartEvent $_) })
        }
        $lines += $netLines
        if ($proc) {
            $left = Get-Leftovers $s $proc.Id $startUtc
            if ($left) { $lines += "Laissé derrière lui : $left" }
        }
        $lines += "Processus apparus pendant ce test : $($pids.Count)"
        if ($closed.Count) { $lines += "Fermés à la fin : $($closed -join ', ')" }
        if ($survivors.Count) { $lines += "ENCORE OUVERTS après fermeture : $($survivors -join ', ')" }
        if ($s.RempartArrete) { $lines += 'REMPART ARRÊTÉ OU REDÉMARRÉ PENDANT CE TEST.' }
        Add-Detail $s ($lines -join "`r`n")

        $color = switch -Wildcard ([string]$s.Lance) { 'BLOQU*' { 'Green' } 'NEUTRALIS*' { 'Green' } 'MIS EN PAUSE' { 'Green' } 'RIEN VU' { 'Red' } default { 'Yellow' } }
        Write-Line ('  {0,3}  {1,-26} {2,-13} {3}{4}' -f $s.N, (Get-Short ([string]$s.Nom) 26), $s.Categorie, $s.Lance,
                $(if ($s.LanceMenace) { " - $($s.LanceMenace)" } else { '' })) $color
        Save-State
        Write-Report
    }
    # Ce que Rempart a compris de chaque fichier raté, ou signalé seulement (laissé en place, simple alerte) : son analyse détaillée, en texte
    # (le fichier lui-même ne sort jamais de la VM), pour comprendre chaque raté au passage suivant.
    $service = Join-Path $env:ProgramFiles 'Rempart\Rempart.Service.exe'
    $missed = @($samples | Where-Object { ($_.Arrivee -in 'RIEN VU', 'SIGNALÉ (laissé en place)' -or $_.Lance -in 'RIEN VU', 'ALERTE (suspect)', 'VU (surveillé)') -and $_.Chemin -and (Test-Path -LiteralPath $_.Chemin) })
    if ($missed.Count -and (Test-Path $service)) {
        Write-Line "Analyse détaillée des $($missed.Count) fichier(s) ratés ou seulement signalés (texte seulement)…"
        foreach ($s in $missed) {
            $o = Join-Path $script:Out ('details\{0:000}-analyse.txt' -f [int]$s.N)
            if (Test-Path $o) { continue }
            Send-LabNews "analyse détaillée du n° $($s.N)"
            try {
                $p = Start-Process -FilePath $service -ArgumentList @('--inspect', "`"$($s.Chemin)`"") -NoNewWindow -PassThru `
                    -RedirectStandardOutput $o -RedirectStandardError ($o + '.err')
                if (-not $p.WaitForExit(180000)) {
                    try { $p.Kill() } catch { }
                    Add-Detail $s "Analyse détaillée arrêtée au bout de 3 minutes : le fichier « $(Split-Path $o -Leaf) » n'en contient que le début."
                }
            } catch { Add-Detail $s "Analyse détaillée impossible : $($_.Exception.Message)" }
        }
    }

    foreach ($s in $samples) {
        if (-not $s.LancementFait -and -not $s.Lance -and $s.Arrivee -notin 'NEUTRALISÉ', 'BLOQUÉ À L''ÉCRITURE', 'ERREUR DU LABO', 'DISPARU (sans trace de Rempart)') {
            $s.Lance = 'NON LANÇABLE ICI'
        }
    }
    if ($script:SuiviRestes) {
        $null = Invoke-LabSim @('restes-final', (Get-LeftoverFolder)) 120
        Stop-LeftoverTracking
    }
    $script:State.Phase = 'fini'
    Save-State
    Write-Report
}

# Dernier essai, sans virus : le rapport est déjà écrit, un ennui ici ne peut rien faire perdre.
$faux = Join-Path $script:Out 'essai-rancongiciel.txt'
if (-not $EssaiSurCePC -and $script:State.Phase -eq 'fini' -and -not (Test-Path $faux)) {
    Send-LabNews 'dernier essai, sans virus : un faux rançongiciel'
    Write-Line 'Dernier essai, sans virus : un faux rançongiciel renomme ses propres faux documents (2 minutes au plus)…'
    $w = Invoke-LabSim @('ransom-essai', $faux) 150
    if (-not (Test-Path $faux)) { [IO.File]::WriteAllText($faux, "PAS FAIT : code $($w.Code) $($w.Output)", (New-Object Text.UTF8Encoding($true))) }
    foreach ($line in @(Get-Content $faux -Encoding UTF8)) { Write-Line "  $line" 'Gray' }
    Write-Report
}

# ------------------------------------------------------------------ 4. Rapport et sortie des résultats
Write-Banner 'TEST TERMINÉ' 'Green'
Get-Content (Join-Path $script:Out 'RAPPORT.txt') -Encoding UTF8 | Select-Object -First 25 | ForEach-Object { Write-Host $_ }
Write-Line ''
Write-Line "Rapport complet dans la VM : $(Join-Path $script:Out 'RAPPORT.txt')"
if ($EssaiSurCePC) {
    $script:State.Exporte = $true
    Save-State
    Write-Line 'Essai sur ce PC : pas de sortie des résultats.' 'Yellow'
    exit 0
}
$null = Export-Results
Wait-Close
