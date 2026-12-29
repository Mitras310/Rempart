<#
  Rempart - outils communs du labo (VM de test uniquement). Chargé par tout-tester.ps1, garde-atomic.ps1 et lancer-atomic.ps1.

  Pourquoi : le 04/12, deux séries se sont figées au test 171 et ne se sont jamais débloquées. Pour fermer un processus
  figé, le garde lançait taskkill.exe, et chaque script compilait ses outils au démarrage (Add-Type lance le compilateur
  csc.exe) : quand Windows ne démarre plus de programme, ces remèdes restaient bloqués eux aussi. Ici :
    - les outils sont compilés UNE fois, au début de la série, puis chargés depuis le disque (aucun programme lancé) ;
    - Stop-LabTree      ferme un processus et tous ses descendants DIRECTEMENT (jamais bloquant) ;
    - Start-LabProcess  démarre un programme avec un temps maximal : si Windows ne répond plus, on le sait au lieu de figer ;
    - Restart-LabVm     redémarre la VM en dernier recours (la série reprend seule à l'ouverture de la session) ;
    - Watchdog          « homme mort » interne : si la fenêtre principale ne donne plus signe de vie pendant 15 min
                        (figée, et même si plus aucun programme ne démarre), la VM redémarre par un appel direct à Windows.
#>

$LabProcSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace RempartLab
{
    public static class Proc
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public long Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32FirstW(IntPtr snap, ref PROCESSENTRY32W entry);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32NextW(IntPtr snap, ref PROCESSENTRY32W entry);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")] private static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int handle);
        [DllImport("kernel32.dll")] private static extern bool GetConsoleMode(IntPtr handle, out uint mode);
        [DllImport("kernel32.dll")] private static extern bool SetConsoleMode(IntPtr handle, uint mode);
        [DllImport("kernel32.dll")] private static extern uint SetThreadExecutionState(uint flags);
        [DllImport("ntdll.dll")] private static extern int NtResumeProcess(IntPtr process);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint length, IntPtr previous, IntPtr returned);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool InitiateSystemShutdownExW(string machine, string message, uint timeout, bool force, bool reboot, uint reason);

        /// <summary>PID -> PID du parent, lus en une photo du noyau (ni WMI, ni programme lancé).</summary>
        public static Dictionary<int, int> Parents()
        {
            var map = new Dictionary<int, int>();
            IntPtr snap = CreateToolhelp32Snapshot(0x2, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;
            try
            {
                var e = new PROCESSENTRY32W();
                e.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snap, ref e))
                {
                    do { map[(int)e.th32ProcessID] = (int)e.th32ParentProcessID; } while (Process32NextW(snap, ref e));
                }
            }
            finally { CloseHandle(snap); }
            return map;
        }

        public static List<int> Descendants(int root)
        {
            var parents = Parents();
            var result = new List<int>();
            var queue = new Queue<int>();
            var seen = new HashSet<int>();
            queue.Enqueue(root);
            seen.Add(root);
            while (queue.Count > 0)
            {
                int current = queue.Dequeue();
                foreach (var pair in parents)
                {
                    if (pair.Value == current && pair.Key > 4 && seen.Add(pair.Key))
                    {
                        result.Add(pair.Key);
                        queue.Enqueue(pair.Key);
                    }
                }
            }
            return result;
        }

        public static bool Kill(int pid)
        {
            IntPtr h = OpenProcess(0x0001, false, (uint)pid); // PROCESS_TERMINATE
            if (h == IntPtr.Zero) return false;
            try { return TerminateProcess(h, 1); } finally { CloseHandle(h); }
        }

        /// <summary>Ferme les descendants (les plus profonds d'abord) puis la racine ; jamais « except ».</summary>
        public static int KillTree(int root, int except)
        {
            var victims = Descendants(root);
            victims.Reverse();
            int killed = 0;
            foreach (int pid in victims) { if (pid != except && Kill(pid)) killed++; }
            if (root != except && Kill(root)) killed++;
            return killed;
        }

        public static bool Resume(int pid)
        {
            IntPtr h = OpenProcess(0x0800, false, (uint)pid); // PROCESS_SUSPEND_RESUME
            if (h == IntPtr.Zero) return false;
            try { return NtResumeProcess(h) == 0; } finally { CloseHandle(h); }
        }

        /// <summary>Redémarrage forcé dans 20 s (raison : application figée, prévu).</summary>
        public static bool Reboot(string message)
        {
            IntPtr token;
            if (OpenProcessToken(GetCurrentProcess(), 0x0028, out token)) // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
            {
                long luid;
                if (LookupPrivilegeValueW(null, "SeShutdownPrivilege", out luid))
                {
                    var tp = new TOKEN_PRIVILEGES();
                    tp.PrivilegeCount = 1;
                    tp.Luid = luid;
                    tp.Attributes = 2; // SE_PRIVILEGE_ENABLED
                    AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
                CloseHandle(token);
            }
            return InitiateSystemShutdownExW(null, message, 20, true, true, 0x80040005);
        }

        /// <summary>Un clic dans une console la fige (mode « Sélection ») jusqu'à l'appui sur Échap : désactivé.</summary>
        public static void DisableQuickEdit()
        {
            IntPtr stdin = GetStdHandle(-10);
            uint mode;
            if (GetConsoleMode(stdin, out mode)) SetConsoleMode(stdin, (mode & ~0x40u) | 0x80u);
        }

        /// <summary>Pas de mise en veille ni d'écran éteint pendant la série (true), puis retour à la normale (false).</summary>
        public static void KeepAwake(bool on)
        {
            SetThreadExecutionState(on ? 0x80000003u : 0x80000000u);
        }

        // ---------------------------------------------------------------- « Homme mort » interne
        private static long _lastTick = DateTime.UtcNow.Ticks;
        private static Thread _watchdog;
        private static volatile bool _watchdogStop;

        /// <summary>« Je suis vivant » de la fenêtre qui a armé le chien de garde.</summary>
        public static void Tick() { Interlocked.Exchange(ref _lastTick, DateTime.UtcNow.Ticks); }

        /// <summary>
        /// Fil à part, dans le processus lui-même : si Tick() n'est plus appelé pendant « seconds », la VM redémarre par un
        /// appel direct à Windows (marche même quand plus aucun programme ne démarre). « maxReboots » redémarrages au plus
        /// par série, comptés par les fichiers redemarrage-N.txt du dossier de secours (partagés avec secours.cmd).
        /// </summary>
        public static void StartWatchdog(int seconds, string rescueDir, int maxReboots, string journal, string message)
        {
            Tick();
            _watchdogStop = false;
            if (_watchdog != null) return;
            _watchdog = new Thread(() =>
            {
                while (!_watchdogStop)
                {
                    Thread.Sleep(5000);
                    if (_watchdogStop) return;
                    double quiet = TimeSpan.FromTicks(DateTime.UtcNow.Ticks - Interlocked.Read(ref _lastTick)).TotalSeconds;
                    if (quiet < seconds) continue;
                    try
                    {
                        int n = 1;
                        while (n <= maxReboots && File.Exists(Path.Combine(rescueDir, "redemarrage-" + n + ".txt"))) n++;
                        if (n > maxReboots)
                        {
                            Log(journal, "[homme mort] série figée depuis " + (int)(quiet / 60) + " min, mais déjà " + maxReboots + " redémarrages de secours : plus de redémarrage.");
                            return;
                        }
                        File.WriteAllText(Path.Combine(rescueDir, "redemarrage-" + n + ".txt"), DateTime.Now.ToString("o") + " homme mort interne");
                        Log(journal, "[homme mort] fenêtre principale figée depuis " + (int)(quiet / 60) + " min : redémarrage de la VM (" + n + "e fois), la série reprendra au test suivant.");
                    }
                    catch { }
                    Reboot(message);
                    return;
                }
            });
            _watchdog.IsBackground = true;
            _watchdog.Name = "RempartLab homme mort";
            _watchdog.Start();
        }

        public static void StopWatchdog() { _watchdogStop = true; _watchdog = null; }

        private static void Log(string journal, string text)
        {
            try { File.AppendAllText(journal, DateTime.Now.ToString("dd/MM HH:mm:ss") + "  " + text + Environment.NewLine); } catch { }
        }
    }
}
'@

# Compilé une seule fois (au début de la série, quand tout va bien), puis chargé depuis le disque : plus aucun lancement
# du compilateur quand un script de surveillance démarre en pleine panne. Le nom du fichier suit le code source.
if (-not ('RempartLab.Proc' -as [type])) {
    $labHash = [BitConverter]::ToString((New-Object Security.Cryptography.SHA256Managed).ComputeHash([Text.Encoding]::UTF8.GetBytes($LabProcSource))).Replace('-', '').Substring(0, 12)
    $labCache = Join-Path ([IO.Path]::GetTempPath()) 'RempartLab'
    $labDll = Join-Path $labCache "RempartLab.Proc-$labHash.dll"
    $loaded = $false
    if (Test-Path $labDll) {
        try { Add-Type -Path $labDll -ErrorAction Stop; $loaded = $true } catch { }
    }
    if (-not $loaded) {
        try {
            New-Item -ItemType Directory -Force $labCache | Out-Null
            $tmp = Join-Path $labCache "RempartLab.Proc-$labHash-$PID.dll"
            Add-Type -TypeDefinition $LabProcSource -OutputAssembly $tmp -ErrorAction Stop
            Move-Item $tmp $labDll -Force -ErrorAction SilentlyContinue
            if (-not ('RempartLab.Proc' -as [type])) { Add-Type -Path $(if (Test-Path $labDll) { $labDll } else { $tmp }) -ErrorAction Stop }
        }
        catch { }
        if (-not ('RempartLab.Proc' -as [type])) { Add-Type -TypeDefinition $LabProcSource }
    }
}

# Ferme un processus et tous ses descendants, sans jamais lancer de programme. Renvoie un petit compte rendu.
function Stop-LabTree([int]$Id) {
    if ($Id -le 4 -or $Id -eq $PID) { return 'aucun processus' }
    $n = 0
    try { $n = [RempartLab.Proc]::KillTree($Id, $PID) } catch { }
    Stop-Process -Id $Id -Force -ErrorAction SilentlyContinue
    return "processus $Id fermé avec ses descendants ($n fermé(s))"
}

# Démarre un programme (paramètres de Start-Process) dans un fil à part, Seconds au plus.
# Si Windows ne le démarre pas à temps : exception « Windows ne démarre plus de programme », au lieu de rester figé.
# OnWait est appelé pendant l'attente (battement « je suis vivant »).
$script:LabRunspace = $null
function Start-LabProcess([hashtable]$Params, [int]$Seconds = 60, [scriptblock]$OnWait = $null) {
    if (-not $script:LabRunspace -or $script:LabRunspace.RunspaceAvailability -ne 'Available') {
        $script:LabRunspace = [runspacefactory]::CreateRunspace()
        $script:LabRunspace.Open()
    }
    $ps = [PowerShell]::Create()
    $ps.Runspace = $script:LabRunspace
    $null = $ps.AddCommand('Start-Process').AddParameters($Params).AddParameter('PassThru', $true).AddParameter('ErrorAction', 'Stop')
    $async = $ps.BeginInvoke()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $async.IsCompleted) {
        if ($sw.Elapsed.TotalSeconds -ge $Seconds) {
            $null = $ps.BeginStop($null, $null)   # surtout ne pas attendre sa fin
            $script:LabRunspace = $null
            throw "Windows ne démarre plus de programme : $($Params['FilePath']) toujours pas lancé après $Seconds s"
        }
        Start-Sleep -Milliseconds 100
        if ($OnWait) { & $OnWait }
    }
    try { $result = @($ps.EndInvoke($async)) }
    catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        throw $e.Message
    }
    finally { $ps.Dispose() }
    $p = $result | Where-Object { $_ -is [Diagnostics.Process] } | Select-Object -First 1
    if (-not $p) { throw "démarrage de $($Params['FilePath']) refusé" }
    $null = $p.Handle   # garde le handle : sans lui, PowerShell 5 perd le code de sortie
    return $p
}

# Redémarre la VM (forcé, dans 20 s). Renvoie $false si Windows refuse ; sinon attend la fin (10 min au plus).
function Restart-LabVm([string]$Why) {
    $ok = $false
    try { $ok = [RempartLab.Proc]::Reboot("Rempart - labo : $Why. La série de tests reprendra à l'ouverture de la session.") } catch { }
    if (-not $ok) {
        try { Restart-Computer -Force -ErrorAction Stop; $ok = $true } catch { }
    }
    if (-not $ok) { return $false }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalMinutes -lt 10) { Start-Sleep -Seconds 5 }
    return $false
}

# ------------------------------------------------------------------ Microsoft Defender
# Defender coupé depuis Sécurité Windows se rallume tout seul au bout d'un moment : pendant une longue série, il peut
# arrêter un test AVANT que Rempart ne le voie (« Accès refusé » au lancement de cmd.exe ou powershell.exe). Ces outils
# relèvent son état à chaque test et lisent ce qu'il a fait. Ils ne changent JAMAIS ses réglages : c'est l'utilisateur qui
# coupe Defender dans Sécurité Windows (un script qui le couperait serait, à juste titre, bloqué comme un virus).
# Lecture par CIM avec délai maximal : un Defender qui ne répond plus ne fige jamais la série.
function Get-DefenderState {
    try {
        $s = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName 'MSFT_MpComputerStatus' -OperationTimeoutSec 15 -ErrorAction Stop
        $rt = [bool]$s.RealTimeProtectionEnabled
        # Âge des signatures : sans réseau, Defender ne reconnaît que ce que sa dernière mise à jour connaissait.
        $sig = 'inconnues'
        try {
            if ($s.AntivirusSignatureLastUpdated) {
                $sig = 'version {0} du {1:dd/MM/yyyy HH:mm} (il y a {2} jour(s))' -f $s.AntivirusSignatureVersion,
                    ([datetime]$s.AntivirusSignatureLastUpdated).ToLocalTime(), $s.AntivirusSignatureAge
            }
        }
        catch { }
        return [pscustomobject]@{ Available = $true; RealTime = $rt; Behavior = [bool]$s.BehaviorMonitorEnabled
            Ioav = [bool]$s.IoavProtectionEnabled; Tamper = [bool]$s.IsTamperProtected; Signatures = $sig
            Text = ('temps réel={0}, comportement={1}, téléchargements={2}, anti-falsification={3}' -f
                $rt, [bool]$s.BehaviorMonitorEnabled, [bool]$s.IoavProtectionEnabled, [bool]$s.IsTamperProtected) }
    }
    catch {
        return [pscustomobject]@{ Available = $false; RealTime = $false; Behavior = $false; Ioav = $false; Tamper = $false
            Signatures = 'inconnues'; Text = 'indisponible (désactivé ou absent)' }
    }
}

# Ce que Defender (et le contrôle des applications de Windows) a fait entre From et To : détections, blocages, règles
# de réduction de la surface d'attaque, protection rallumée ou coupée. Heures locales.
$DefenderEventIds = @{
    'Microsoft-Windows-Windows Defender/Operational' = @(1006, 1007, 1015, 1116, 1117, 1121, 1122, 1125, 1126, 5000, 5001)
    'Microsoft-Windows-CodeIntegrity/Operational'    = @(3033, 3034, 3076, 3077)
    'Microsoft-Windows-AppLocker/EXE and DLL'        = @(8004, 8007)
}
$DefenderBlockIds = @(1006, 1007, 1015, 1116, 1117, 1121, 1122, 1125, 1126, 3033, 3077, 8004, 8007)
function Get-DefenderEvents([datetime]$From, [datetime]$To) {
    $found = @()
    foreach ($log in $DefenderEventIds.Keys) {
        try {
            $found += @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $DefenderEventIds[$log]; StartTime = $From; EndTime = $To } `
                    -MaxEvents 30 -ErrorAction Stop | ForEach-Object {
                    $ev = $_
                    $what = switch ($ev.Id) {
                        { $_ -in 1116, 1006, 1015 } { 'menace détectée' }
                        { $_ -in 1117, 1007 } { 'action contre une menace' }
                        { $_ -in 1121, 1122 } { 'règle de réduction de la surface d''attaque' }
                        { $_ -in 1125, 1126 } { 'protection réseau' }
                        5000 { 'protection en temps réel RALLUMÉE' }
                        5001 { 'protection en temps réel coupée' }
                        { $_ -in 3033, 3034, 3076, 3077 } { 'contrôle d''intégrité du code' }
                        default { 'AppLocker' }
                    }
                    # Champs précis de l'événement (menace, programme, commande…) ; à défaut, son message.
                    $data = [ordered]@{}
                    try { foreach ($d in ([xml]$ev.ToXml()).Event.EventData.Data) { if ($d.Name) { $data[[string]$d.Name] = [string]$d.'#text' } } } catch { }
                    $parts = @(foreach ($k in 'Threat Name', 'Action Name', 'Process Name', 'Path', 'Target Commandline', 'File Name', 'FilePath', 'ID') {
                            if ($data.Contains($k) -and $data[$k]) { '{0}={1}' -f $k, $data[$k] }
                        })
                    $text = if ($parts.Count) { $parts -join ' ; ' } else { (([string]$ev.Message) -replace '\s+', ' ').Trim() }
                    if ($text.Length -gt 400) { $text = $text.Substring(0, 400) + '…' }
                    [pscustomobject]@{ Time = $ev.TimeCreated; Id = $ev.Id; Blocks = ($DefenderBlockIds -contains $ev.Id); What = $what; Text = $text }
                })
        }
        catch { }   # « aucun événement » est aussi une exception de Get-WinEvent
    }
    return @($found | Sort-Object Time)
}

# ------------------------------------------------------------------ Labo automatique : dire au PC où en est la VM, et lire sa réponse
# Passe par les « propriétés » de VirtualBox : ni réseau, ni dossier partagé. Sans effet hors d'une VM VirtualBox.
$VBoxControl = @("$env:SystemRoot\System32\VBoxControl.exe", "$env:ProgramFiles\Oracle\VirtualBox Guest Additions\VBoxControl.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1

function Send-LabState([string]$Step, [string]$Text) {
    Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Text) -ForegroundColor Cyan
    if (-not $VBoxControl) { return }
    $flat = $Text -replace '[\x00-\x1f"|]', ' '
    if ($flat.Length -gt 300) { $flat = $flat.Substring(0, 300) }
    try { & $VBoxControl --nologo guestproperty set '/RempartLab/Etat' ('{0}|{1}|{2}' -f [DateTime]::UtcNow.Ticks, $Step, $flat) | Out-Null } catch { }
}

function Get-LabOrder {
    if (-not $VBoxControl) { return '' }
    try { if ("$(@(& $VBoxControl --nologo guestproperty get '/RempartLab/Ordre') -join ' ')" -match 'Value: ([A-Z-]+)') { return $Matches[1] } } catch { }
    return ''
}
