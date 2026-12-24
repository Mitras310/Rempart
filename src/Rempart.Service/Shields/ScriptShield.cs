using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Service.Etw;

namespace Rempart.Service.Shields;

/// <summary>
/// Protection contre les attaques sans fichier : analyse en temps réel du contenu transmis à AMSI
/// (PowerShell, VBScript, JScript, macros Office VBA, assemblages .NET chargés en mémoire) et des blocs
/// de script PowerShell désobfusqués. Le processus hôte est arrêté si le contenu est malveillant.
/// </summary>
public sealed class ScriptShield : ShieldBase
{
    private const string Owner = "script";
    private const string ScriptBlockKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";

    private readonly BlockingCollection<(int Pid, byte[] Content, string Name, string Source, string? FilePath)> _work = new(2000);
    private readonly ConcurrentDictionary<string, DateTime> _recentHashes = new();

    /// <summary>Verdicts des contenus malveillants récemment détectés (même empreinte → même réponse, sans réanalyse).</summary>
    private readonly ConcurrentDictionary<string, ScanResult> _recentThreats = new();
    private CancellationTokenSource? _cts;
    private readonly List<Thread> _workers = new();

    public ScriptShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.Script;
    public override string Name => "Protection des scripts";
    public override string Description => "Analyse en mémoire PowerShell, VBScript, JScript, macros et code .NET : bloque les attaques sans fichier.";

    protected override void OnStart()
    {
        if (!Engine.Etw.IsRunning)
        {
            SetStatus(ShieldStatus.Degraded, "Mode dégradé — seuls les fichiers de script sont analysés (installez le service pour l'analyse en mémoire)");
            return;
        }

        _cts = new CancellationTokenSource();
        for (int i = 0; i < 2; i++)
        {
            var t = new Thread(WorkerLoop) { IsBackground = true, Name = $"Rempart Script #{i}" };
            t.Start();
            _workers.Add(t);
        }

        // AMSI : événement 1101 (contenu analysé). PowerShell : 4104 (bloc de script).
        Engine.Etw.Subscribe(Owner, EtwHub.Amsi, ulong.MaxValue, new[] { 1101 }, OnAmsi);
        Engine.Etw.Subscribe(Owner, EtwHub.PowerShell, ulong.MaxValue, new[] { 4104 }, OnPowerShell);
        ApplyScriptBlockLogging();
        SetStatus(ShieldStatus.Active, "Actif — AMSI et PowerShell analysés en mémoire");
    }

    protected override void OnStop()
    {
        Engine.Etw.Unsubscribe(Owner);
        _cts?.Cancel();
        foreach (var t in _workers)
        {
            t.Join(TimeSpan.FromSeconds(2));
        }

        _workers.Clear();
    }

    protected override void OnSettingsChanged() => ApplyScriptBlockLogging();

    /// <summary>Active/désactive la journalisation des blocs de script PowerShell (stratégie locale), uniquement si Rempart la gère.</summary>
    private void ApplyScriptBlockLogging()
    {
        try
        {
            if (Engine.Settings.PowerShellScriptBlockLogging)
            {
                using var key = Registry.LocalMachine.CreateSubKey(ScriptBlockKey, writable: true);
                key.SetValue("EnableScriptBlockLogging", 1, RegistryValueKind.DWord);
                key.SetValue("RempartManaged", 1, RegistryValueKind.DWord);
            }
            else
            {
                using var key = Registry.LocalMachine.OpenSubKey(ScriptBlockKey, writable: true);
                if (key?.GetValue("RempartManaged") is int managed && managed == 1)
                {
                    key.DeleteValue("EnableScriptBlockLogging", false);
                    key.DeleteValue("RempartManaged", false);
                }
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Stratégie de journalisation PowerShell non modifiable");
        }
    }

    private void OnAmsi(TraceEvent e)
    {
        int pid = e.ProcessID;
        if ((pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)))
        {
            return;
        }

        string app = EtwHub.GetString(e, "appname") ?? "AMSI";
        string contentName = EtwHub.GetString(e, "contentname") ?? "";
        // Le décodeur TDH n'expose pas le champ binaire « content » : on le lit dans les données brutes.
        byte[]? content = EtwHub.GetBytes(e, "content") ?? ParseAmsiContent(e.EventData());
        if (content is null || content.Length < 16)
        {
            return;
        }
        string virtualName = VirtualName(app, contentName);
        Submit(pid, content, virtualName, $"AMSI ({ShortApp(app)})", contentName);
    }

    private void OnPowerShell(TraceEvent e)
    {
        int pid = e.ProcessID;
        if ((pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)))
        {
            return;
        }

        string? text = EtwHub.GetString(e, "ScriptBlockText");
        if (string.IsNullOrWhiteSpace(text) || text.Length < 16)
        {
            return;
        }

        string path = EtwHub.GetString(e, "Path") ?? "";
        string name = string.IsNullOrEmpty(path) ? "scriptblock.ps1" : path;
        Submit(pid, Encoding.Unicode.GetBytes(text), name, "Bloc de script PowerShell", path);

        // Un long script arrive en morceaux : un piège coupé en deux à la bonne ligne ne se voit que dans le texte entier.
        int total = EtwHub.GetInt(e, "MessageTotal"), number = EtwHub.GetInt(e, "MessageNumber");
        if (total > 1 && EtwHub.GetString(e, "ScriptBlockId") is { Length: > 0 } block && _pieces.Rejoin($"{pid}|{block}", number, total, text, DateTime.UtcNow) is { } whole)
        {
            Submit(pid, Encoding.Unicode.GetBytes(whole), name, "Bloc de script PowerShell", path);
        }
    }

    private readonly ScriptPieces _pieces = new();

    private long _overflowUtc;

    private void Submit(int pid, byte[] content, string name, string source, string? filePath)
    {
        if (_work.TryAdd((pid, content, name, source, filePath)))
        {
            return;
        }

        // File pleine : quelqu'un lance des milliers de scripts à la fois, peut-être pour en cacher un. Dit une fois toutes les dix minutes.
        long now = DateTime.UtcNow.Ticks, last = Interlocked.Read(ref _overflowUtc);
        if (now - last > TimeSpan.FromMinutes(10).Ticks && Interlocked.CompareExchange(ref _overflowUtc, now, last) == last)
        {
            string who = Engine.Processes.Get(pid)?.Name ?? $"PID {pid}";
            Log.LogWarning("File des scripts pleine : contenu non analysé (dernier demandeur : {Name})", who);
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Script,
                Severity = Severity.Medium,
                Title = "Trop de scripts à la fois",
                Detail = $"Des milliers de scripts sont lancés en même temps, le dernier par « {who} » : certains n'ont pas pu être analysés. Cela peut servir à en cacher un.",
                Pid = pid,
                ShieldId = Id
            });
        }
    }

    /// <summary>
    /// Le fichier annoncé contient-il vraiment ce script ? PowerShell laisse un script choisir le nom de fichier qu'il annonce : sans cette
    /// vérification, il suffirait de se réclamer d'un fichier signé par Microsoft, ou d'un dossier exclu.
    /// </summary>
    internal static bool ComesFrom(string? filePath, byte[] content)
    {
        if (string.IsNullOrEmpty(filePath) || filePath.Length <= 3 || filePath[1] != ':' || filePath[2] != '\\')
        {
            return false;
        }

        try
        {
            using var file = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (file.Length is 0 or > 16 << 20)
            {
                return false;
            }

            byte[] bytes = new byte[file.Length];
            file.ReadExactly(bytes);
            string said = PlainText(content);
            return said.Any(c => c != NotAscii) && PlainText(bytes).Contains(said, StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Contrôle : les modules livrés avec PowerShell, lus comme PowerShell 5 les lit (alphabet du PC quand le fichier n'a pas de marque), sont-ils
    /// bien reconnus comme venant de leur fichier ? Tout PowerShell en charge au démarrage : un seul raté, et chaque lancement serait suspect.
    /// </summary>
    internal static (int Read, List<string> Foreign) WindowsModules()
    {
        int read = 0;
        var foreign = new List<string>();
        string home = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules");
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true };
        foreach (string file in Directory.Exists(home) ? Directory.EnumerateFiles(home, "*.ps*1", options) : [])
        {
            byte[] raw;
            try
            {
                raw = File.ReadAllBytes(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            if (raw.Length is < 16 or > 4 << 20)
            {
                continue;
            }

            bool marked = raw[0] == 0xFF && raw[1] == 0xFE || raw[0] == 0xFE && raw[1] == 0xFF || raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF;
            string heard = marked ? Rempart.Core.Engine.ScriptAnalyzer.DecodeText(raw) : Encoding.Latin1.GetString(raw);
            read++;
            if (!ComesFrom(file, Encoding.Unicode.GetBytes(heard)))
            {
                foreign.Add(Path.GetFileName(file));
            }
        }

        return (read, foreign);
    }

    private const char NotAscii = '\u00A4';

    /// <summary>
    /// Texte réduit à ce qui se compare : sans espaces, et chaque suite de caractères accentués ou spéciaux ramenée à un seul signe. PowerShell 5
    /// lit un fichier sans marque d'encodage dans l'alphabet du PC : le « © » des modules de Windows n'y donne pas les mêmes lettres que chez nous.
    /// </summary>
    private static string PlainText(byte[] raw)
    {
        string text = Rempart.Core.Engine.ScriptAnalyzer.DecodeText(raw);
        var plain = new StringBuilder(text.Length);
        bool special = false;
        foreach (char c in text)
        {
            // Les espaces spéciaux (« à » lu dans un autre alphabet donne « Ã » puis une espace insécable) comptent comme des signes, pas comme des blancs.
            if (c == '\uFEFF' || c < 128 && char.IsWhiteSpace(c))
            {
                continue;
            }

            if (c < 128)
            {
                plain.Append(c);
                special = false;
            }
            else if (!special)
            {
                plain.Append(NotAscii);
                special = true;
            }
        }

        return plain.ToString();
    }

    /// <summary>
    /// Disposition de l'événement AMSI 1101 : session (UInt64), scanStatus (UInt8), scanResult (UInt32),
    /// appname (UTF-16 terminé par 0), contentname (UTF-16 terminé par 0), contentsize (UInt32), originalsize (UInt32),
    /// content (contentsize octets), puis empreinte et indicateur de filtrage. Données ETW compactes (sans alignement).
    /// </summary>
    internal static byte[]? ParseAmsiContent(byte[]? raw)
    {
        if (raw is null || raw.Length < 13 + 4 + 8)
        {
            return null;
        }

        int offset = 8 + 1 + 4;
        for (int s = 0; s < 2; s++)
        {
            while (offset + 1 < raw.Length && (raw[offset] != 0 || raw[offset + 1] != 0))
            {
                offset += 2;
            }

            offset += 2; // terminateur
            if (offset >= raw.Length)
            {
                return null;
            }
        }

        if (offset + 8 > raw.Length)
        {
            return null;
        }

        uint contentSize = BitConverter.ToUInt32(raw, offset);
        offset += 8; // contentsize + originalsize
        if (contentSize == 0 || contentSize > raw.Length - offset)
        {
            return null;
        }

        return raw.AsSpan(offset, (int)contentSize).ToArray();
    }

    private static string ShortApp(string app)
    {
        int idx = app.IndexOf('_');
        return idx > 0 ? app[..idx] : app;
    }

    internal static string VirtualName(string app, string contentName)
    {
        string a = app.ToLowerInvariant();
        // Un script lancé depuis un fichier « .txt » ou « .log » reste un script : son nom ne doit pas le faire passer pour
        // un simple texte, c'est le moteur qui l'exécute (VBScript, JScript, PowerShell…) qui décide de son type.
        if (!string.IsNullOrEmpty(contentName) && contentName.Contains('\\') &&
            !Rempart.Core.Engine.FileTypeDetector.IsReadableText(Path.GetExtension(contentName)))
        {
            return contentName;
        }

        if (a.StartsWith("powershell", StringComparison.Ordinal))
        {
            return "memoire.ps1";
        }

        if (a.Contains("vbscript") || a.Contains("office_vba") || a.Contains("vba"))
        {
            return "memoire.vbs";
        }

        if (a.Contains("jscript"))
        {
            return "memoire.js";
        }

        if (a.Contains("dotnet"))
        {
            return "memoire.dll";
        }

        return "memoire.txt";
    }

    private void WorkerLoop()
    {
        try
        {
            foreach (var item in _work.GetConsumingEnumerable(_cts!.Token))
            {
                try
                {
                    Analyze(item.Pid, item.Content, item.Name, item.Source, item.FilePath);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Analyse de script en mémoire impossible");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt
        }
    }

    /// <summary>
    /// Vrai proxy CDXML produit par Windows : il porte sa mécanique interne (« __cmdletization_ ») et ne contient ni
    /// téléchargement, ni exécution de code. Citer simplement le nom du module en commentaire ne suffit plus à échapper à l'analyse.
    /// </summary>
    internal static bool IsGeneratedProxy(string text) =>
        text.Contains("Microsoft.PowerShell.Cmdletization", StringComparison.Ordinal) &&
        text.Contains("__cmdletization_", StringComparison.Ordinal) &&
        !ProxyForbidden.Any(w => text.Contains(w, StringComparison.OrdinalIgnoreCase));

    private static readonly string[] ProxyForbidden =
    {
        // string.Concat (et non « + ») : assemblé à l'exécution, notre propre fichier ne contient pas ces mots.
        string.Concat("Invoke-Expr", "ession"), string.Concat("Download", "String"), string.Concat("Download", "File"), string.Concat("Net.Web", "Client"),
        string.Concat("Invoke-Web", "Request"), string.Concat("Invoke-Rest", "Method"), string.Concat("FromBase64", "String"), string.Concat("Start-Pro", "cess"),
        string.Concat("Add-Ty", "pe"), string.Concat("Reflection.Ass", "embly"), string.Concat("Virtual", "Alloc"), string.Concat("Net.Soc", "kets"),
        string.Concat("WriteAll", "Bytes"), string.Concat("Get-ProcAdd", "ress"), string.Concat("AmsiU", "tils"), string.Concat("-Encoded", "Command")
    };

    private static string Extract(string text)
    {
        string t = System.Text.RegularExpressions.Regex.Replace(text, @"\s+", " ").Trim();
        return t.Length <= 260 ? t : t[..260] + "…";
    }

    /// <summary>« $env:TEMP\x.exe » → chemin réel, d'après le dossier de l'utilisateur qui a lancé le script (si on le connaît).</summary>
    private static string ExpandForUser(string destination, Core.ProcessRecord rec)
    {
        string d = destination.Trim('"', '\'');
        var m = System.Text.RegularExpressions.Regex.Match(rec.CommandLine ?? "", @"[A-Za-z]:\\Users\\[^\\""']+", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        string profile = m.Success ? m.Value : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return d.Replace("$env:TEMP", profile + @"\AppData\Local\Temp", StringComparison.OrdinalIgnoreCase)
                .Replace("$env:USERPROFILE", profile, StringComparison.OrdinalIgnoreCase)
                .Replace("$env:PUBLIC", @"C:\Users\Public", StringComparison.OrdinalIgnoreCase)
                .Replace("$env:ProgramData", @"C:\ProgramData", StringComparison.OrdinalIgnoreCase);
    }

    private void Analyze(int pid, byte[] content, string name, string source, string? filePath)
    {
        // Script chargé depuis un fichier d'un dossier exclu par l'utilisateur (dossier de projet, outil de test…) :
        // on respecte l'exclusion. Les commandes qu'il lance et les programmes qu'il crée restent surveillés.
        if (!string.IsNullOrEmpty(filePath) && filePath.Length > 3 && filePath[1] == ':' && filePath[2] == '\\' &&
            Engine.Exclusions.IsPathExcluded(filePath) && ComesFrom(filePath, content))
        {
            return;
        }

        string hash = Convert.ToHexString(SHA256.HashData(content));
        var others = new List<int>();
        if (!_underway.TryAdd(hash, others))
        {
            // Le même script lancé deux fois au même instant : le second attend le verdict du premier au lieu de lui échapper.
            if (_underway.TryGetValue(hash, out var waiting))
            {
                lock (waiting)
                {
                    waiting.Add(pid);
                }
            }

            if (_underway.ContainsKey(hash) || !_recentThreats.TryGetValue(hash, out var judged))
            {
                return;
            }

            Repeat(pid, source, judged);
            return;
        }

        try
        {
            Judge(pid, content, name, source, filePath, hash);
        }
        finally
        {
            _underway.TryRemove(hash, out _);
            if (_recentThreats.TryGetValue(hash, out var threat))
            {
                List<int> also;
                lock (others)
                {
                    also = others.Where(p => p != pid).Distinct().ToList();
                }

                also.ForEach(p => Repeat(p, source, threat));
            }
        }
    }

    /// <summary>Scripts en cours d'analyse, et les autres programmes qui lancent le même contenu pendant ce temps.</summary>
    private readonly ConcurrentDictionary<string, List<int>> _underway = new();

    /// <summary>Contenu déjà jugé malveillant : même réponse, sans nouvelle analyse.</summary>
    private void Repeat(int pid, string source, ScanResult known)
    {
        var repeat = Engine.Processes.Get(pid);
        if (repeat is not null && !Engine.Exclusions.IsProcessExcluded(repeat.ImagePath))
        {
            Engine.Response.HandleProcessThreat(repeat, known.Score, known.ThreatName ?? "Rempart:Script/Malicious", known.Category,
                $"{source} : {known.Findings.FirstOrDefault()?.Description ?? "contenu malveillant"} (contenu déjà détecté)", this,
                quarantineImage: false, suspendOnSuspicious: true);
        }
    }

    private void Judge(int pid, byte[] content, string name, string source, string? filePath, string hash)
    {
        var now = DateTime.UtcNow;
        if (_recentHashes.TryGetValue(hash, out var seen) && (now - seen).TotalMinutes < 10)
        {
            // Contenu déjà analysé : on réutilise le VERDICT (un script malveillant rejoué doit être arrêté à chaque fois).
            if (_recentThreats.TryGetValue(hash, out var known))
            {
                Repeat(pid, source, known);
            }

            return;
        }

        _recentHashes[hash] = now;
        if (_recentHashes.Count > 5000)
        {
            foreach (var old in _recentHashes.Where(kv => (now - kv.Value).TotalMinutes > 10).Select(kv => kv.Key).ToList())
            {
                _recentHashes.TryRemove(old, out _);
                _recentThreats.TryRemove(old, out _);
            }
        }

        CountEvent();
        Engine.IncrementScriptsAnalyzed();

        // Zéro faux positif : un module ou script signé (ex. module Defender de Microsoft, qui DÉFINIT les paramètres
        // -DisableRealtimeMonitoring) n'est pas un script malveillant.
        if (!string.IsNullOrEmpty(filePath) && filePath.Length > 3 && filePath[1] == ':' && filePath[2] == '\\' && File.Exists(filePath))
        {
            // La signature d'un inconnu ne suffit pas (un certificat se vole), et le script doit vraiment venir de ce fichier.
            var trust = Engine.Trust.Verify(filePath);
            if ((trust.Level == TrustLevel.Microsoft || trust.Level == TrustLevel.Signed && !EstablishedPublishers.IsUnproven(trust.Level, trust.Signer, filePath, habitual: false)) &&
                ComesFrom(filePath, content))
            {
                return;
            }
        }

        // Proxys générés automatiquement par Windows pour les modules CDXML (Defender, NetSecurity...).
        string text = Rempart.Core.Engine.ScriptAnalyzer.DecodeText(content);
        if (IsGeneratedProxy(text))
        {
            return;
        }

        var rec = Engine.Processes.Get(pid);
        if (rec is not null && Engine.Exclusions.IsProcessExcluded(rec.ImagePath))
        {
            _recentHashes.TryRemove(hash, out _); // approuvé chez lui seulement : lancé par un autre, ce contenu sera jugé
            return;
        }

        var result = Engine.Scanner.ScanBuffer(content, name, Engine.CurrentScanOptions(), executed: true);
        if (!result.IsThreat)
        {
            // Transfert de fichier écrit en script : bloqué s'il n'a pas d'usage honnête, sinon noté et gardé en mémoire.
            bool fromFile = !string.IsNullOrEmpty(filePath) && filePath.Contains('\\');
            if (rec is null)
            {
                return;
            }

            // Règles Sigma sur le texte du script : un indice de plus pour l'enquête et le fil de l'attaque, jamais un blocage.
            if (Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(Rempart.Core.Engine.Sigma.SigmaEngine.Default?.Script(text) ?? new(), "SCRIPT") is { } known)
            {
                Engine.ProcessShield.Trace(new ThreatFinding(known.RuleId, known.Name, known.Category, Math.Min(known.Score, Engine.Settings.Thresholds.Suspicious - 1), known.Description), rec.Name, rec.ImagePath, pid,
                    $"{known.Description} ({source}) Extrait : {Extract(text)}", this, text);
            }

            if (Rempart.Core.Engine.ScriptTransfer.Analyze(text, fromFile) is not { } transfer)
            {
                return;
            }

            Engine.ProcessShield.FlagTransfer(pid, rec.Name);
            if (transfer.Destination is { Length: > 3 } destination)
            {
                Engine.ProcessShield.RememberDownload(ExpandForUser(destination, rec), rec.Name);
            }

            // Réglage « Bloquer » : le script qui télécharge est mis en pause et l'utilisateur décide (jamais un module chargé depuis un fichier).
            if (Engine.Settings.ScriptDownloads == TransferPolicy.Block && !fromFile && transfer is { Category: ThreatCategory.Downloader, Score: >= 25 })
            {
                transfer = transfer with
                {
                    Score = Math.Max(transfer.Score, Engine.Settings.Thresholds.Suspicious),
                    Description = transfer.Description + " Votre réglage demande une confirmation."
                };
            }

            var finding = new ThreatFinding("CMD.TOOL." + transfer.Id, transfer.ThreatName, transfer.Category, transfer.Score, transfer.Description);
            if (transfer.Score < Engine.Settings.Thresholds.Suspicious)
            {
                Engine.ProcessShield.Trace(finding, rec.Name, rec.ImagePath, pid,
                    $"{transfer.Description} ({source}) Extrait : {Extract(text)}", this, text);
                return;
            }

            result = new ScanResult { Path = result.Path, Score = transfer.Score, ThreatName = transfer.ThreatName, Category = transfer.Category,
                Verdict = transfer.Score >= Engine.Settings.Thresholds.Malicious ? Verdict.Malicious : Verdict.Suspicious };
            result.Findings.Add(finding);
        }

        _recentThreats[hash] = result;

        string reason = $"{source} : {result.Findings.FirstOrDefault()?.Description ?? "contenu malveillant"}";
        if (rec is not null)
        {
            Engine.Response.HandleProcessThreat(rec, result.Score, result.ThreatName ?? "Rempart:Script/Malicious", result.Category,
                reason, this, quarantineImage: false, suspendOnSuspicious: true);
        }
        else
        {
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Script,
                Severity = result.Verdict == Verdict.Malicious ? Severity.High : Severity.Medium,
                Title = $"Script {(result.Verdict == Verdict.Malicious ? "malveillant" : "suspect")} exécuté en mémoire",
                Detail = reason,
                Pid = pid,
                ShieldId = Id,
                ThreatName = result.ThreatName,
                Score = result.Score
            });
        }

        // Si le script provient d'un fichier sur disque, le neutraliser aussi.
        if (result.Verdict == Verdict.Malicious && name.Contains('\\') && File.Exists(name))
        {
            var fileResult = Engine.Scanner.ScanFile(name, Engine.CurrentScanOptions(), default);
            if (fileResult.Verdict == Verdict.Malicious)
            {
                Engine.Response.HandleFileThreat(fileResult, this, Name);
            }
        }
    }
}
