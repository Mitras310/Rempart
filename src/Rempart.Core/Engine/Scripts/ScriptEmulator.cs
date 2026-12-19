using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Jint;
using Jint.Runtime;
using JsEngine = Jint.Engine;

namespace Rempart.Core.Engine.Scripts;

/// <summary>Un geste observé pendant l'exécution d'un script dans le bac à sable.</summary>
public sealed class EmulationEvent
{
    /// <summary>object, launch, fetch, send, store, write, copy, delete, registry, regread, shortcut, task, code, remote, wmi, call, member, set, read, mkdir, keys, secret, remotecode, clip.</summary>
    public string Kind { get; set; } = "";

    public string Detail { get; set; } = "";

    public string? Path { get; set; }

    /// <summary>Contenu binaire enregistré (Base64).</summary>
    public string? Base64 { get; set; }

    /// <summary>Contenu texte enregistré (fichier écrit, code exécuté à la volée, données envoyées).</summary>
    public string? Text { get; set; }
}

/// <summary>Ce que le bac à sable a vu (ou pourquoi il s'est arrêté).</summary>
public sealed class EmulationReport
{
    public List<EmulationEvent> Events { get; set; } = new();

    /// <summary>Le script est allé jusqu'au bout (ou a appelé WScript.Quit).</summary>
    public bool Completed { get; set; }

    /// <summary>Arrêté par une limite de temps, d'instructions ou de mémoire (boucle d'attente, script très long).</summary>
    public bool TimedOut { get; set; }

    /// <summary>Le programme du bac à sable s'est arrêté brutalement (jamais Rempart lui-même).</summary>
    public bool Crashed { get; set; }

    public string? Error { get; set; }

    /// <summary>Faux décor où le script a tourné : « windows » (Windows Script Host, mshta), « node » ou « browser ».</summary>
    public string World { get; set; } = "windows";

    public long ElapsedMs { get; set; }

    /// <summary>Coupé parce que le PC était surchargé, pas parce que le script est long : ce qui a été vu compte, mais il faudra le relire.</summary>
    [JsonIgnore]
    public bool Hurried { get; set; }
}

/// <summary>Demande transmise au programme isolé qui exécute le bac à sable.</summary>
public sealed class EmulationRequest
{
    public string Text { get; set; } = "";

    public string Extension { get; set; } = ".js";

    public string Name { get; set; } = "script.js";
}

/// <summary>Preuves tirées d'une exécution dans le bac à sable, prêtes pour le cerveau des scripts.</summary>
public sealed class EmulationEvidence
{
    public required EmulationReport Report { get; init; }

    public List<string> Objects { get; } = new();

    public List<string> Commands { get; } = new();

    public List<string> Urls { get; } = new();

    public List<string> Code { get; } = new();

    public List<string> Registry { get; } = new();

    public List<string> Persistence { get; } = new();

    public List<(string Path, string? Text, byte[]? Bytes)> Files { get; } = new();

    /// <summary>Mots de passe, clés ou portefeuilles que le script est allé lire.</summary>
    public List<string> Secrets { get; } = new();

    /// <summary>Textes placés dans le presse-papiers.</summary>
    public List<string> Clipboard { get; } = new();

    /// <summary>Le script a exécuté ce qu'une adresse Internet lui a répondu.</summary>
    public bool RunsRemoteCode { get; set; }

    public bool CopiesSelf { get; set; }

    public bool DeletesSelf { get; set; }

    /// <summary>Gestes rendus sous forme de pseudo-code (minuscules) pour les mêmes repères que les scripts en clair.</summary>
    public string PseudoCode { get; set; } = "";

    /// <summary>Le script a utilisé Windows (objets, commandes, téléchargements, fichiers) : c'est un script Windows Script Host.</summary>
    public bool UsedWindows => Report.World == "windows" && (Objects.Count > 0 || Commands.Count > 0 || Urls.Count > 0 || Files.Count > 0);

    /// <summary>Programmes Windows (MZ/PE) que le script a écrits sur le disque.</summary>
    public IEnumerable<byte[]> Programs => Files.Where(f => f.Bytes is not null && ScriptEmulator.IsProgram(f.Bytes)).Select(f => f.Bytes!);

    /// <summary>Résumé lisible : « télécharge …, enregistre …, lance … ».</summary>
    public string Summary()
    {
        var parts = new List<string>();
        foreach (string url in Urls.Take(2))
        {
            parts.Add("télécharge " + Short(url, 90));
        }

        foreach (var file in Files.Take(2))
        {
            parts.Add((file.Bytes is not null && ScriptEmulator.IsProgram(file.Bytes) ? "dépose le programme " : "enregistre ") + Short(file.Path, 90));
        }

        foreach (string command in Commands.Take(2))
        {
            parts.Add(command.Contains(ScriptEmulator.ReceivedMark, StringComparison.Ordinal) ? "lance une commande reçue d'Internet" : $"lance « {Short(command.Trim(), 110)} »");
        }

        if (Secrets.Count > 0)
        {
            parts.Add("lit " + Short(Secrets[0], 90));
        }

        if (Clipboard.Count > 0)
        {
            parts.Add($"copie « {Short(Clipboard[0], 110)} » dans le presse-papiers");
        }

        if (Persistence.Count > 0)
        {
            parts.Add("s'inscrit au démarrage de Windows");
        }

        if (CopiesSelf)
        {
            parts.Add("se recopie");
        }

        if (Code.Count > 0)
        {
            parts.Add($"exécute du code fabriqué à la volée ({Code.Sum(c => c.Length):N0} caractères)");
        }

        return string.Join(", ", parts);
    }

    private static string Short(string s, int max)
    {
        string flat = new(s.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        return flat.Length <= max ? flat : flat[..max] + "…";
    }
}

/// <summary>
/// Bac à sable des scripts JavaScript de Windows (JScript, lancés par wscript.exe ou cscript.exe). Le script est EXÉCUTÉ par
/// un interpréteur JavaScript écrit en C# (Jint), dans un programme à part, sans Internet et sans le moindre accès au PC :
/// les objets de Windows (WScript.Shell, ADODB.Stream, XMLHTTP, WMI…) sont des imitations qui notent ce que le script leur
/// demande — télécharger telle adresse, enregistrer tel fichier, lancer telle commande, s'inscrire au démarrage — sans
/// jamais le faire. Un camouflage, aussi épais soit-il, finit par appeler ces objets : c'est ce que voit le bac à sable.
/// Les noms d'objets sont coupés par « {~} » (voir <see cref="ScriptBrain"/>).
/// </summary>
public static partial class ScriptEmulator
{
    /// <summary>Taille maximale d'un script exécuté (au-delà : dépliage seul).</summary>
    public const int MaxScriptChars = 3_000_000;

    private const int MaxEvents = 800;
    private const int MaxDetailChars = 16_000;
    private const int MaxTextChars = 2_000_000;
    private const long MaxBase64Chars = 24_000_000;
    private const long MaxTextBudget = 8_000_000;

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>
    /// Exécution isolée (programme à part, limité en mémoire et sans droit de lancer d'autres programmes), fournie par le
    /// service. Sans elle, Rempart ne fait que déplier les scripts.
    /// </summary>
    public static Func<EmulationRequest, CancellationToken, EmulationReport?>? IsolatedRunner { get; set; }

    private static readonly ConcurrentDictionary<string, EmulationEvidence?> Cache = new(StringComparer.Ordinal);

    public static bool IsSupported(string extension) => extension.ToLowerInvariant() is ".js" or ".jse" or ".mjs" or ".cjs" or ".hta";

    /// <summary>
    /// Faut-il exécuter ce script dans le bac à sable ? JScript reconnu, ou JavaScript « web » arrivé d'Internet / rangé dans
    /// un dossier à risque (un camouflage peut imiter une bibliothèque web). Jamais un fichier encodé (.jse « #@~^ »).
    /// </summary>
    public static bool ShouldEmulate(string text, string extension, Func<bool> exposed)
    {
        if (IsolatedRunner is null || !IsSupported(extension) || text.Length is < 24 or > MaxScriptChars ||
            text.AsSpan().TrimStart().StartsWith("#@~^", StringComparison.Ordinal))
        {
            return false;
        }

        if (extension.Equals(".hta", StringComparison.OrdinalIgnoreCase))
        {
            return ScriptUnfolder.HtaJavaScript(text).Length > 0; // page HTA : toujours exécutée par Windows, jamais par un navigateur
        }

        return !(extension.ToLowerInvariant() is ".mjs" or ".cjs" || ScriptUnfolder.LooksLikeWebScript(text)) || exposed();
    }

    [ThreadStatic]
    private static int _missed;

    /// <summary>
    /// Nombre de fois où, sur ce fil, le bac à sable n'a pas pu faire son travail (PC surchargé, programme isolé indisponible).
    /// L'analyse d'un fichier pendant laquelle ce nombre augmente est incomplète : son verdict « sain » n'est pas définitif.
    /// </summary>
    public static int Missed => _missed;

    /// <summary>Exécute (une seule fois par contenu) le script dans le bac à sable isolé et en tire des preuves.</summary>
    public static EmulationEvidence? TryEmulate(string text, string extension, string name, CancellationToken ct = default)
    {
        var runner = IsolatedRunner;
        if (runner is null)
        {
            return null;
        }

        string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        if (Cache.TryGetValue(key, out var known))
        {
            return known;
        }

        EmulationReport? report;
        try
        {
            report = runner(new EmulationRequest { Text = text, Extension = extension, Name = string.IsNullOrWhiteSpace(name) ? "script" + extension : name }, ct);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or JsonException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
        {
            report = null;
        }

        if (report is null)
        {
            _missed++;
            return null; // bac à sable indisponible (occupé, arrêt) : pas de mise en cache, on réessaiera
        }

        var evidence = Evidence(report);
        if (report.Hurried)
        {
            _missed++;
            return evidence; // vu trop vite : sert maintenant, mais ne tient pas lieu de réponse définitive
        }

        if (Cache.Count > 4_096)
        {
            Cache.Clear();
        }

        Cache[key] = evidence;
        return evidence;
    }

    /// <summary>Vrai pour un programme Windows : « MZ », puis la signature « PE\0\0 » à l'endroit annoncé.</summary>
    public static bool IsProgram(byte[] bytes)
    {
        if (bytes.Length < 0x40 || bytes[0] != 'M' || bytes[1] != 'Z')
        {
            return false;
        }

        int e = BitConverter.ToInt32(bytes, 0x3C);
        return e > 0 && e <= bytes.Length - 4 && bytes[e] == 'P' && bytes[e + 1] == 'E' && bytes[e + 2] == 0 && bytes[e + 3] == 0;
    }

    // ------------------------------------------------------------------ Preuves

    public static EmulationEvidence Evidence(EmulationReport report)
    {
        var ev = new EmulationEvidence { Report = report };
        var pseudo = new StringBuilder();
        string shellRun = U("wscript{~}.shell.r{~}un(\"");
        foreach (var e in report.Events)
        {
            string d = e.Detail ?? "";
            switch (e.Kind)
            {
                case "object":
                    Add(ev.Objects, d);
                    pseudo.Append(U("create{~}object(\"")).Append(d.ToLowerInvariant()).Append("\")\n");
                    break;
                case "launch":
                    Add(ev.Commands, d);
                    pseudo.Append(shellRun).Append(d.ToLowerInvariant()).Append("\")\n").Append(d.ToLowerInvariant()).Append('\n');
                    break;
                case "fetch":
                case "remote":
                    Add(ev.Urls, UrlOf(d));
                    pseudo.Append(U("msxml2.xml{~}http.open(\"")).Append(d.ToLowerInvariant()).Append("\")\n");
                    if (e.Kind == "remote")
                    {
                        pseudo.Append("eval(\"").Append(d.ToLowerInvariant()).Append("\")\n");
                    }

                    break;
                case "store":
                case "write":
                    byte[]? bytes = null;
                    if (e.Base64 is { Length: > 0 } b64)
                    {
                        try
                        {
                            bytes = Convert.FromBase64String(b64);
                        }
                        catch (FormatException)
                        {
                            bytes = null;
                        }
                    }

                    if (ev.Files.Count < 16)
                    {
                        ev.Files.Add((e.Path ?? "", e.Text, bytes));
                    }

                    pseudo.Append(e.Kind == "store" ? U("adodb{~}.stream.saveto{~}file(\"") : U("scripting.filesystem{~}object.createtext{~}file(\""))
                        .Append((e.Path ?? "").ToLowerInvariant()).Append("\")\n");
                    break;
                case "copy":
                    if (e.Path == "self")
                    {
                        ev.CopiesSelf = true;
                        pseudo.Append(U("wscript.scriptfull{~}name\n"));
                    }

                    pseudo.Append(U("scripting.filesystem{~}object.copy{~}file(\"")).Append(d.ToLowerInvariant()).Append("\")\n");
                    if (d.Contains(U("\\start menu\\programs\\{~}startup"), StringComparison.OrdinalIgnoreCase))
                    {
                        Add(ev.Persistence, d);
                    }

                    break;
                case "delete":
                    if (e.Path == "self")
                    {
                        ev.DeletesSelf = true;
                    }

                    break;
                case "registry":
                    Add(ev.Registry, d);
                    pseudo.Append("regwrite(\"").Append(d.ToLowerInvariant()).Append("\")\n");
                    if (d.Contains(U("currentversion\\{~}run"), StringComparison.OrdinalIgnoreCase) ||
                        d.Contains(U("\\winlogon\\{~}shell"), StringComparison.OrdinalIgnoreCase) || d.Contains(U("\\winlogon\\{~}userinit"), StringComparison.OrdinalIgnoreCase))
                    {
                        Add(ev.Persistence, d);
                    }

                    break;
                case "shortcut":
                    pseudo.Append((e.Path ?? "").ToLowerInvariant()).Append(" <- ").Append(d.ToLowerInvariant()).Append('\n');
                    if ((e.Path ?? "").Contains(U("\\programs\\{~}startup"), StringComparison.OrdinalIgnoreCase))
                    {
                        Add(ev.Persistence, (e.Path ?? "") + " → " + d);
                    }

                    break;
                case "task":
                    Add(ev.Persistence, d);
                    pseudo.Append(U("schtasks /{~}create ")).Append(d.ToLowerInvariant()).Append('\n');
                    break;
                case "code":
                    if (e.Text is { Length: >= 16 } code && ev.Code.Count < 6)
                    {
                        ev.Code.Add(code);
                        pseudo.Append("eval(\"…\")\n");
                    }

                    break;
                case "secret":
                    Add(ev.Secrets, d);
                    break;
                case "clip":
                    Add(ev.Clipboard, d);
                    break;
                case "remotecode":
                    ev.RunsRemoteCode = true;
                    break;
                case "wmi":
                case "call":
                case "member":
                case "set":
                case "keys":
                    pseudo.Append(d.ToLowerInvariant()).Append('\n');
                    break;
            }

            if (pseudo.Length > 4_000_000)
            {
                break;
            }
        }

        ev.PseudoCode = pseudo.ToString();
        return ev;
    }

    private static void Add(List<string> list, string value)
    {
        if (value.Length > 0 && list.Count < 24 && !list.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(value);
        }
    }

    private static string UrlOf(string detail)
    {
        int space = detail.IndexOf(' ');
        return space > 0 && space < 10 && detail[..space].All(char.IsLetter) ? detail[(space + 1)..] : detail;
    }

    // ------------------------------------------------------------------ Programme isolé

    /// <summary>Point d'entrée du programme isolé : lit la demande (JSON) sur l'entrée standard, écrit le rapport.</summary>
    public static int RunChild()
    {
        EmulationRequest? request;
        using (var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)))
        {
            request = JsonSerializer.Deserialize<EmulationRequest>(reader.ReadToEnd());
        }

        var report = request is null ? new EmulationReport { Error = "demande illisible" } : Emulate(request.Text, request.Extension, request.Name);
        using var stdout = Console.OpenStandardOutput();
        JsonSerializer.Serialize(stdout, report);
        stdout.Flush();
        return 0;
    }

    // ------------------------------------------------------------------ Exécution

    /// <summary>
    /// Exécute le script ici même, sur un fil à grande pile (expressions très imbriquées). À n'appeler que dans le programme
    /// isolé ou dans les autotests : un script malveillant ne doit jamais tourner dans le service.
    /// </summary>
    public static EmulationReport Emulate(string text, string extension, string name, TimeSpan? budget = null)
    {
        var limit = budget ?? TimeSpan.FromSeconds(3);
        string ext = extension.ToLowerInvariant();
        if (ext == ".hta")
        {
            return EmulateIn("windows", ScriptUnfolder.HtaJavaScript(text), ext, name, limit);
        }

        // Faux Windows d'abord : c'est lui qui exécute un fichier .js ouvert d'un double-clic. Un script écrit pour Node ou pour
        // une page web n'y fait rien : il est alors rejoué dans le décor pour lequel il est écrit.
        bool module = ext is ".mjs" or ".cjs";
        var report = module ? new EmulationReport() : EmulateIn("windows", text, ext, name, limit);
        if (!module && (Evidence(report).UsedWindows || !ScriptUnfolder.LooksLikeWebScript(text)))
        {
            return report;
        }

        var shorter = limit < TimeSpan.FromSeconds(2) ? limit : TimeSpan.FromSeconds(2);
        var node = EmulateIn("node", text, ext, name, shorter);
        if (node.Events.Any(IsGesture) || module || !BrowserWords.Any(w => text.Contains(w, StringComparison.Ordinal)))
        {
            return node;
        }

        var page = EmulateIn("browser", text, ext, name, shorter);
        return page.Events.Any(IsGesture) ? page : node;
    }

    private static readonly string[] BrowserWords = { "document", "window", "navigator", "location", "addEventListener" };

    private static bool IsGesture(EmulationEvent e) => e.Kind is "launch" or "fetch" or "send" or "write" or "secret" or "remotecode" or "clip" or "copy" or "delete";

    private static EmulationReport EmulateIn(string world, string text, string extension, string name, TimeSpan limit)
    {
        EmulationReport? report = null;
        var thread = new Thread(() => report = EmulateCore(world, text, extension, name, limit), 256 * 1024 * 1024) { IsBackground = true, Name = "Bac à sable" };
        thread.Start();
        if (!thread.Join(limit + TimeSpan.FromSeconds(3)))
        {
            return new EmulationReport { World = world, TimedOut = true, Error = "délai dépassé" };
        }

        return report ?? new EmulationReport { World = world, Crashed = true };
    }

    private static EmulationReport EmulateCore(string world, string text, string extension, string name, TimeSpan limit)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var report = new EmulationReport { World = world };
        bool windows = world == "windows";
        long base64Budget = MaxBase64Chars;
        long textBudget = MaxTextBudget;
        bool quit = false;

        void Record(string? kind, string? detail, string? path, string? b64, string? content)
        {
            if (report.Events.Count >= MaxEvents || string.IsNullOrEmpty(kind))
            {
                return;
            }

            string? keep = null;
            if (b64 is { Length: > 0 } && b64.Length <= base64Budget)
            {
                keep = b64;
                base64Budget -= b64.Length;
            }

            string? body = null;
            if (content is { Length: > 0 } && textBudget > 0)
            {
                body = Cap(content, (int)Math.Min(MaxTextChars, textBudget));
                textBudget -= body.Length;
            }

            report.Events.Add(new EmulationEvent
            {
                Kind = kind,
                Detail = Cap(detail, MaxDetailChars),
                Path = path is { Length: > 0 } ? Cap(path, 1_000) : null,
                Base64 = keep,
                Text = body
            });
        }

        string self = text;
        string selfName = string.IsNullOrWhiteSpace(name) ? "script" + extension : Path.GetFileName(name);
        JsEngine engine;
        try
        {
            engine = new JsEngine(o =>
            {
                o.LimitMemory(512_000_000); // octets alloués au total pendant l'exécution
                o.TimeoutInterval(limit);
                o.MaxStatements(40_000_000);
                o.LimitRecursion(400);
                o.RegexTimeoutInterval(TimeSpan.FromMilliseconds(500));
            });
            engine.SetValue("__rec", new Action<string?, string?, string?, string?, string?>(Record));
            engine.SetValue("__quit", new Action(() => quit = true));
            engine.SetValue("__textToB64", new Func<string?, string?, string>(TextToBase64));
            engine.SetValue("__b64ToText", new Func<string?, string?, string>(Base64ToText));
            engine.SetValue("__joinB64", new Func<string?, string>(JoinBase64));
            engine.SetValue("__hexToB64", new Func<string?, string>(HexToBase64));
            engine.SetValue("__self", self);
            engine.SetValue("__selfPath", @"C:\Users\user\Downloads\" + selfName);
            engine.SetValue("__selfName", selfName);
            if (windows)
            {
                engine.Execute(Prelude);
                if (extension == ".hta")
                {
                    engine.Execute(HtaPrelude);
                }
            }
            else
            {
                engine.SetValue("__world", world);
                engine.SetValue("__inflate", new Func<string?, string>(InflateBase64));
                engine.SetValue("__decipher", new Func<string?, string?, string?, string?, string>(DecipherBase64));
                engine.SetValue("__rempart_fail", new Action<string?>(e => report.Error ??= Cap(e, 300)));
                engine.Execute(WebPrelude);
            }
        }
        catch (Exception ex)
        {
            report.Error = "bac à sable non préparé : " + Cap(ex.Message, 300);
            return report;
        }

        try
        {
            engine.Execute(windows ? Prepare(text) : PrepareWeb(text, world == "node"));
            report.Completed = true;
        }
        catch (JavaScriptException) when (quit)
        {
            report.Completed = true;
        }
        catch (Exception ex)
        {
            string type = ex.GetType().Name;
            report.TimedOut = ex is TimeoutException || type.Contains("StatementsCount", StringComparison.Ordinal) ||
                              type.Contains("ExecutionCanceled", StringComparison.Ordinal) || type.Contains("MemoryLimit", StringComparison.Ordinal);
            report.Error = type + " : " + Cap(ex.Message, 300);
        }

        if (!windows)
        {
            // Suites différées (promesses, minuteries, réponses Internet imaginaires) : déroulées tant qu'il reste du temps.
            try
            {
                bool more = true;
                for (int i = 0; more && i < 60 && sw.Elapsed < limit; i++)
                {
                    engine.Advanced.ProcessTasks();
                    more = engine.Invoke("__rempart_tick").ToString() == "true";
                }

                engine.Advanced.ProcessTasks();
            }
            catch (Exception ex)
            {
                report.Error ??= ex.GetType().Name + " : " + Cap(ex.Message, 300);
            }
        }

        try
        {
            if (windows)
            {
                engine.Invoke("__rempart_flush");
            }
        }
        catch (Exception)
        {
            // fichiers ouverts non refermés : déjà notés au mieux
        }

        report.ElapsedMs = sw.ElapsedMilliseconds;
        return report;
    }

    private static string Cap(string? s, int max) => s is null ? "" : s.Length <= max ? s : s[..max];

    // ------------------------------------------------------------------ Compilation conditionnelle de JScript

    private static readonly Regex CcMarkers = new(@"/\*@cc_on|/\*@|@\*/|@cc_on\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex CcIf = new(@"@(if|elif)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex CcElse = new(@"@else\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex CcEnd = new(@"@end\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex CcSet = new(@"@set\s+@(\w+)\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex CcSystem = new(@"(?<![\w@])@_(\w+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// JScript cache parfois son code dans des commentaires « /*@cc_on … @*/ » (compilation conditionnelle) que seul
    /// Windows exécute : ils deviennent du JavaScript ordinaire (@if → if, @set @x → variable). Sans « @cc_on », rien ne
    /// change (les annotations « /*@__PURE__*/ » des bibliothèques web restent des commentaires).
    /// </summary>
    public static string Prepare(string text)
    {
        if (!text.Contains("@cc_on", StringComparison.OrdinalIgnoreCase))
        {
            return text;
        }

        try
        {
            var names = CcSet.Matches(text).Select(m => m.Groups[1].Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            string t = CcMarkers.Replace(text, " ");
            t = CcSet.Replace(t, m => "var __cc_" + m.Groups[1].Value + " =");
            t = CcConditions(t);
            t = CcElse.Replace(t, "} else {");
            t = CcEnd.Replace(t, "}");
            t = CcSystem.Replace(t, m => m.Groups[1].Value.ToLowerInvariant() switch
            {
                "jscript_version" => "5.8",
                "jscript_build" => "22955",
                "x86" or "mac" or "alpha" or "mc680x0" or "powerpc" => "false",
                _ => "true"
            });
            foreach (string n in names)
            {
                t = Regex.Replace(t, @"(?<![\w@])@" + Regex.Escape(n) + @"\b", "__cc_" + n, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
            }

            return t;
        }
        catch (RegexMatchTimeoutException)
        {
            return text;
        }
    }

    /// <summary>« @if (condition) » → « if (condition) { », « @elif (condition) » → « } else if (condition) { ».</summary>
    private static string CcConditions(string t)
    {
        var sb = new StringBuilder(t.Length + 64);
        int at = 0;
        foreach (Match m in CcIf.Matches(t))
        {
            if (m.Index < at)
            {
                continue;
            }

            int depth = 1, i = m.Index + m.Length;
            while (i < t.Length && depth > 0)
            {
                depth += t[i] == '(' ? 1 : t[i] == ')' ? -1 : 0;
                i++;
            }

            sb.Append(t, at, m.Index - at)
              .Append(m.Groups[1].Value.Equals("elif", StringComparison.OrdinalIgnoreCase) ? "} else if (" : "if (")
              .Append(t, m.Index + m.Length, i - (m.Index + m.Length))
              .Append(" {");
            at = i;
        }

        return at == 0 ? t : sb.Append(t, at, t.Length - at).ToString();
    }

    // ------------------------------------------------------------------ Octets (flux binaires imités)

    private static Encoding EncodingFor(string? charset)
    {
        string c = (charset ?? "").Trim().ToLowerInvariant();
        if (c is "" or "unicode" or "utf-16" or "utf-16le")
        {
            return Encoding.Unicode;
        }

        if (c is "utf-8" or "utf8")
        {
            return new UTF8Encoding(false);
        }

        if (c is "iso-8859-1" or "latin1" or "us-ascii" or "ascii" or "x-ansi")
        {
            return Encoding.Latin1;
        }

        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return int.TryParse(c.Replace("ibm", "", StringComparison.Ordinal).Replace("cp", "", StringComparison.Ordinal), out int page)
                ? Encoding.GetEncoding(page)
                : Encoding.GetEncoding(c);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return Encoding.Latin1;
        }
    }

    private static string TextToBase64(string? text, string? charset) =>
        string.IsNullOrEmpty(text) ? "" : Convert.ToBase64String(EncodingFor(charset).GetBytes(text));

    private static string Base64ToText(string? b64, string? charset)
    {
        try
        {
            return string.IsNullOrEmpty(b64) ? "" : EncodingFor(charset).GetString(Convert.FromBase64String(b64));
        }
        catch (FormatException)
        {
            return "";
        }
    }

    private static string JoinBase64(string? joined)
    {
        if (string.IsNullOrEmpty(joined))
        {
            return "";
        }

        using var ms = new MemoryStream();
        foreach (string part in joined.Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                byte[] b = Convert.FromBase64String(part);
                ms.Write(b, 0, b.Length);
            }
            catch (FormatException)
            {
                // morceau abîmé : ignoré
            }

            if (ms.Length > 18_000_000)
            {
                break;
            }
        }

        return Convert.ToBase64String(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string HexToBase64(string? hex)
    {
        if (string.IsNullOrEmpty(hex))
        {
            return "";
        }

        string clean = new(hex.Where(Uri.IsHexDigit).ToArray());
        if (clean.Length % 2 == 1)
        {
            clean = clean[..^1];
        }

        try
        {
            return Convert.ToBase64String(Convert.FromHexString(clean));
        }
        catch (FormatException)
        {
            return "";
        }
    }

    // ------------------------------------------------------------------ Windows imité

    private static readonly Lazy<string> PreludeText = new(() => U(PreludeMasked));

    private static string Prelude => PreludeText.Value;

    /// <summary>
    /// Imitations des objets de Windows Script Host. Toutes notent ce qu'on leur demande ; aucune ne touche au PC. Les noms
    /// des objets sont insensibles à la casse, comme sous Windows (COM).
    /// </summary>
    private const string PreludeMasked = """
(function (g) {
  var rec = g.__rec, quit = g.__quit, textToB64 = g.__textToB64, b64ToText = g.__b64ToText, joinB64 = g.__joinB64, hexToB64 = g.__hexToB64;
  var SELF = String(g.__self), SELFPATH = String(g.__selfPath), SELFNAME = String(g.__selfName);
  var USER = 'C:\\Users\\user', HOST = 'DESKTOP-7Q2M4KD', slept = 0, openStreams = [];
  var ENV = {
    temp: USER + '\\AppData\\Local\\Temp', tmp: USER + '\\AppData\\Local\\Temp', appdata: USER + '\\AppData\\Roaming',
    localappdata: USER + '\\AppData\\Local', userprofile: USER, 'public': 'C:\\Users\\Public', programdata: 'C:\\ProgramData',
    allusersprofile: 'C:\\ProgramData', windir: 'C:\\Windows', systemroot: 'C:\\Windows', systemdrive: 'C:', homedrive: 'C:',
    homepath: '\\Users\\user', comspec: 'C:\\Windows\\system32\\cmd.exe', computername: HOST, username: 'user', userdomain: HOST,
    processor_architecture: 'AMD64', number_of_processors: '8', os: 'Windows_NT', programfiles: 'C:\\Program Files',
    'programfiles(x86)': 'C:\\Program Files (x86)', commonprogramfiles: 'C:\\Program Files\\Common Files',
    pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC', path: 'C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem',
    logonserver: '\\\\' + HOST, sessionname: 'Console'
  };
  var SPECIAL = {
    desktop: USER + '\\Desktop', allusersdesktop: 'C:\\Users\\Public\\Desktop',
    startup: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Start{~}up',
    allusersstartup: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Start{~}Up',
    appdata: USER + '\\AppData\\Roaming', mydocuments: USER + '\\Documents', favorites: USER + '\\Favorites', fonts: 'C:\\Windows\\Fonts',
    templates: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Templates', programs: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs',
    allusersprograms: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs', startmenu: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu',
    allusersstartmenu: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu', recent: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Recent',
    sendto: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\SendTo', nethood: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Network Shortcuts',
    printhood: USER + '\\AppData\\Roaming\\Microsoft\\Windows\\Printer Shortcuts'
  };
  function str(x) { try { return x === undefined || x === null ? '' : String(x); } catch (e) { return ''; } }
  function low(x) { return str(x).toLowerCase(); }
  function envGet(n) { var v = ENV[low(n)]; return v === undefined ? '' : v; }
  function expand(s) { return str(s).replace(/%([^%\r\n]{1,64})%/g, function (m, n) { var v = ENV[n.toLowerCase()]; return v === undefined ? m : v; }); }
  function base(p) { var s = str(p).replace(/[\\\/]+$/, ''); var i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i < 0 ? s : s.slice(i + 1); }
  function parent(p) { var s = str(p).replace(/[\\\/]+$/, ''); var i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i < 0 ? '' : s.slice(0, i); }
  function isSelf(p) { var l = low(expand(p)); return l.length > 0 && (l === low(SELFPATH) || l === low(SELFNAME)); }
  function bytes(b64) { return { __bytes: str(b64) }; }
  function isBytes(v) { return v !== null && typeof v === 'object' && typeof v.__bytes === 'string'; }
  function prop(o, n, get, set) { Object.defineProperty(o, n, { get: get, set: set || function () {}, enumerable: true, configurable: true }); }
  function com(name, impl) {
    var map = {};
    for (var k in impl) { map[k.toLowerCase()] = k; }
    return new Proxy(impl, {
      get: function (t, p) {
        if (typeof p !== 'string' || p in t) { return t[p]; }
        var k = map[p.toLowerCase()];
        if (k !== undefined) { return t[k]; }
        rec('member', name + '.' + p, '', '', '');
        return undefined;
      },
      set: function (t, p, v) {
        if (typeof p !== 'string') { t[p] = v; return true; }
        var k = map[p.toLowerCase()];
        if (k === undefined) { map[p.toLowerCase()] = p; k = p; }
        t[k] = v;
        return true;
      }
    });
  }
  function any(name) {
    var target = function () {};
    return new Proxy(target, {
      get: function (t, p) {
        if (typeof p !== 'string') { return undefined; }
        if (p === 'toString' || p === 'valueOf') { return function () { return ''; }; }
        rec('member', name + '.' + p, '', '', '');
        return any(name + '.' + p);
      },
      set: function (t, p, v) { if (typeof p === 'string') { rec('set', name + '.' + p + ' = ' + str(v).slice(0, 2000), '', '', ''); } return true; },
      apply: function (t, self, args) {
        var a = [];
        for (var i = 0; i < args.length && i < 8; i++) { a.push(str(args[i]).slice(0, 4000)); }
        rec('call', name + '(' + a.join(', ') + ')', '', '', '');
        return any(name + '()');
      },
      construct: function () { return any('new ' + name); }
    });
  }
  function coll(items) {
    var f = function (i) { return items[typeof i === 'number' ? i : 0]; };
    f.Item = f; f.item = f; f.Count = items.length; f.count = items.length; f.__items = items;
    try { Object.defineProperty(f, 'length', { value: items.length, configurable: true }); } catch (e) {}
    return f;
  }
  function named(lookup) {
    var f = function (n) { return lookup(n); };
    f.Item = f; f.item = f; f.Count = 16; f.count = 16; f.Remove = function () {}; f.__items = [];
    return f;
  }
  function writer(path) {
    var buf = '', closed = false;
    var s = {
      Write: function (t) { if (buf.length < 4000000) { buf += str(t); } },
      WriteLine: function (t) { if (buf.length < 4000000) { buf += str(t) + '\r\n'; } },
      WriteBlankLines: function (n) { for (var i = 0; i < (n | 0) && i < 1000; i++) { buf += '\r\n'; } },
      Close: function () { if (!closed) { closed = true; rec('write', '', path, '', buf); } },
      ReadAll: function () { return ''; }, ReadLine: function () { return ''; }, Read: function () { return ''; },
      Skip: function () {}, SkipLine: function () {}
    };
    prop(s, 'AtEndOfStream', function () { return true; });
    prop(s, 'AtEndOfLine', function () { return true; });
    openStreams.push(s);
    return com('TextStream', s);
  }
  function reader(content) {
    var c = str(content), pos = 0;
    var s = {
      ReadAll: function () { var r = c.slice(pos); pos = c.length; return r; },
      ReadLine: function () { var i = c.indexOf('\n', pos), r; if (i < 0) { r = c.slice(pos); pos = c.length; } else { r = c.slice(pos, i).replace(/\r$/, ''); pos = i + 1; } return r; },
      Read: function (n) { var r = c.substr(pos, n | 0); pos += r.length; return r; },
      Skip: function (n) { pos += n | 0; }, SkipLine: function () { var i = c.indexOf('\n', pos); pos = i < 0 ? c.length : i + 1; },
      Close: function () {}, Write: function () {}, WriteLine: function () {}
    };
    prop(s, 'AtEndOfStream', function () { return pos >= c.length; });
    prop(s, 'AtEndOfLine', function () { return pos >= c.length || c.charAt(pos) === '\r' || c.charAt(pos) === '\n'; });
    return com('TextStream', s);
  }
  g.__rempart_flush = function () { for (var i = 0; i < openStreams.length; i++) { try { openStreams[i].Close(); } catch (e) {} } };
  var specialFolders = named(function (n) { var v = SPECIAL[low(n).replace(/\s+/g, '')]; return v === undefined ? '' : v; });
  function fileObj(p) {
    return com('File', {
      Path: p, Name: base(p), ShortName: base(p), ShortPath: p, Size: isSelf(p) ? SELF.length : 1024, Type: 'Fichier', Attributes: 32,
      DateCreated: new Date(), DateLastModified: new Date(), DateLastAccessed: new Date(), Drive: 'C:', ParentFolder: parent(p),
      Copy: function (d) { rec('copy', p + ' -> ' + expand(d), isSelf(p) ? 'self' : '', '', ''); },
      Move: function (d) { rec('copy', p + ' -> ' + expand(d), isSelf(p) ? 'self' : '', '', ''); },
      Delete: function () { rec('delete', p, isSelf(p) ? 'self' : '', '', ''); },
      OpenAsTextStream: function (m) { var mm = m | 0; return mm === 2 || mm === 8 ? writer(p) : reader(isSelf(p) ? SELF : ''); }
    });
  }
  function folderObj(p) {
    var f = {
      Path: p, Name: base(p), ShortPath: p, Size: 0, Attributes: 16, Files: coll([]), SubFolders: coll([]), ParentFolder: parent(p),
      IsRootFolder: false,
      Copy: function (d) { rec('copy', p + ' -> ' + expand(d), '', '', ''); },
      Delete: function () { rec('delete', p, '', '', ''); },
      CreateTextFile: function (n) { return writer(p + '\\' + str(n)); },
      CopyHere: function (x) { rec('copy', str(x) + ' -> ' + p, isSelf(x) ? 'self' : '', '', ''); },
      MoveHere: function (x) { rec('copy', str(x) + ' -> ' + p, isSelf(x) ? 'self' : '', '', ''); },
      Items: function () { return coll([]); },
      ParseName: function (n) { return fileObj(p + '\\' + str(n)); }
    };
    f.Self = com('FolderItem', { Path: p, Name: base(p) });
    f.toString = function () { return p; };
    return com('Folder', f);
  }
  function driveObj() {
    return com('Drive', { DriveLetter: 'C', DriveType: 2, FileSystem: 'NTFS', IsReady: true, Path: 'C:', RootFolder: folderObj('C:\\'),
      SerialNumber: 1784342095, ShareName: '', TotalSize: 511101239296, FreeSpace: 201101239296, AvailableSpace: 201101239296, VolumeName: '' });
  }
  function fso() {
    return com('Scripting.FileSystemObject', {
      CreateText{~}File: function (p) { return writer(expand(p)); },
      OpenTextFile: function (p, mode) { var m = mode | 0; if (m === 2 || m === 8) { return writer(expand(p)); } rec('read', expand(p), '', '', ''); return reader(isSelf(p) ? SELF : ''); },
      FileExists: function (p) { return isSelf(p); },
      FolderExists: function () { return true; }, DriveExists: function () { return true; },
      CreateFolder: function (p) { rec('mkdir', expand(p), '', '', ''); return folderObj(expand(p)); },
      GetFolder: function (p) { return folderObj(expand(p)); },
      GetFile: function (p) { return fileObj(expand(p)); },
      CopyFile: function (s, d) { rec('copy', expand(s) + ' -> ' + expand(d), isSelf(s) ? 'self' : '', '', ''); },
      MoveFile: function (s, d) { rec('copy', expand(s) + ' -> ' + expand(d), isSelf(s) ? 'self' : '', '', ''); },
      CopyFolder: function (s, d) { rec('copy', expand(s) + ' -> ' + expand(d), '', '', ''); },
      MoveFolder: function (s, d) { rec('copy', expand(s) + ' -> ' + expand(d), '', '', ''); },
      DeleteFile: function (p) { rec('delete', expand(p), isSelf(p) ? 'self' : '', '', ''); },
      DeleteFolder: function (p) { rec('delete', expand(p), '', '', ''); },
      GetSpecial{~}Folder: function (n) { return folderObj(['C:\\Windows', 'C:\\Windows\\System32', ENV.temp][n | 0] || ENV.temp); },
      GetTempName: function () { return 'rad' + Math.floor(Math.random() * 0xFFFFF).toString(16).toUpperCase() + '.tmp'; },
      BuildPath: function (a, b) { return str(a).replace(/\\+$/, '') + '\\' + str(b); },
      GetFileName: function (p) { return base(p); },
      GetBaseName: function (p) { var b = base(p), i = b.lastIndexOf('.'); return i > 0 ? b.slice(0, i) : b; },
      GetExtensionName: function (p) { var b = base(p), i = b.lastIndexOf('.'); return i >= 0 ? b.slice(i + 1) : ''; },
      GetParentFolderName: function (p) { return parent(p); },
      GetAbsolutePathName: function (p) { return expand(p); },
      GetDriveName: function () { return 'C:'; }, GetDrive: function () { return driveObj(); },
      Drives: coll([driveObj()])
    });
  }
  function shortcut(path) {
    var s = { TargetPath: '', Arguments: '', WorkingDirectory: '', WindowStyle: 1, IconLocation: '', Description: '', Hotkey: '', FullName: path };
    s.Save = function () { rec('shortcut', str(s.TargetPath) + ' ' + str(s.Arguments), path, '', ''); };
    return com('WshShortcut', s);
  }
  function execObj() {
    return com('WshExec', { StdOut: reader(''), StdErr: reader(''), StdIn: com('TextStream', { Write: function () {}, WriteLine: function () {}, Close: function () {} }),
      Status: 1, ExitCode: 0, ProcessID: 4242, Terminate: function () {} });
  }
  function wshell() {
    return com('WScript.Shell', {
      Run: function (c) { rec('launch', str(c), '', '', ''); return 0; },
      Ex{~}ec: function (c) { rec('launch', str(c), '', '', ''); return execObj(); },
      Reg{~}Write: function (k, v) { rec('registry', str(k) + ' = ' + str(v).slice(0, 4000), '', '', ''); },
      RegRead: function (k) { rec('regread', str(k), '', '', ''); return ''; },
      RegDelete: function (k) { rec('regread', 'delete ' + str(k), '', '', ''); },
      ExpandEnvironment{~}Strings: function (s) { return expand(s); },
      Environment: function () { return named(envGet); },
      SpecialFolders: specialFolders,
      Create{~}Shortcut: function (p) { return shortcut(expand(p)); },
      Popup: function () { return 1; }, AppActivate: function () { return true; }, LogEvent: function () { return true; },
      Send{~}Keys: function (k) { rec('keys', 'sendkeys ' + str(k), '', '', ''); },
      CurrentDirectory: USER + '\\Downloads'
    });
  }
  function http(name) {
    var url = '', method = 'GET', state = 0, handler = null;
    var o = {
      open: function (m, u) { method = str(m).toUpperCase() || 'GET'; url = str(u); state = 1; rec('fetch', method + ' ' + url, '', '', ''); },
      send: function (b) {
        if (b !== undefined && b !== null && str(b).length > 0) { rec('send', url, '', '', str(b).slice(0, 4000)); }
        state = 4;
        if (typeof handler === 'function') { try { handler(); } catch (e) {} }
      },
      setRequestHeader: function () {}, getResponseHeader: function () { return ''; }, getAllResponseHeaders: function () { return ''; },
      abort: function () {}, setTimeouts: function () {}, waitForResponse: function () { return true; }, setOption: function () {},
      getOption: function () { return 0; }, setProxy: function () {}, setProxyCredentials: function () {}, SetCredentials: function () {},
      SetAutoLogonPolicy: function () {}, SetClientCertificate: function () {},
      status: 200, statusText: 'OK', responseText: '', response{~}Body: bytes(''), responseXML: null, responseStream: null
    };
    prop(o, 'readyState', function () { return state; });
    prop(o, 'onreadystatechange', function () { return handler; }, function (v) { handler = v; });
    return com(name, o);
  }
  function adodb() {
    var parts = [], charset = 'unicode', type = 2, pos = 0;
    function allB64() { var a = []; for (var i = 0; i < parts.length; i++) { a.push(parts[i].b !== undefined ? parts[i].b : textToB64(parts[i].s, charset)); } return joinB64(a.join('|')); }
    function allText() { var out = ''; for (var i = 0; i < parts.length; i++) { out += parts[i].s !== undefined ? parts[i].s : b64ToText(parts[i].b, charset); } return out; }
    var s = {
      Open: function () {}, Close: function () {}, Flush: function () {}, Cancel: function () {},
      SetEOS: function () { if (pos === 0) { parts = []; } },
      Write: function (b) { if (isBytes(b)) { parts.push({ b: b.__bytes }); } else if (b !== undefined && b !== null) { parts.push({ s: str(b) }); } },
      WriteText: function (t) { parts.push({ s: str(t) }); },
      Read: function () { return bytes(allB64()); },
      ReadText: function () { return allText(); },
      SaveTo{~}File: function (p) {
        var path = expand(p), binary = type === 1;
        for (var i = 0; i < parts.length; i++) { if (parts[i].b !== undefined) { binary = true; } }
        if (binary) { rec('store', '', path, allB64(), ''); } else { rec('store', '', path, '', allText()); }
      },
      LoadFrom{~}File: function (p) { rec('read', expand(p), '', '', ''); parts = isSelf(p) ? [{ s: SELF }] : []; },
      CopyTo: function (d) { try { d.__append(parts); } catch (e) {} },
      SkipLine: function () {}, Mode: 3, LineSeparator: -1
    };
    s.__append = function (p) { parts = parts.concat(p); };
    prop(s, 'Type', function () { return type; }, function (v) { type = v | 0; });
    prop(s, 'Charset', function () { return charset; }, function (v) { charset = str(v); });
    prop(s, 'Position', function () { return pos; }, function (v) { pos = v | 0; });
    prop(s, 'Size', function () { var n = 0; for (var i = 0; i < parts.length; i++) { n += parts[i].b !== undefined ? (parts[i].b.length * 3 / 4) | 0 : parts[i].s.length; } return n; });
    prop(s, 'EOS', function () { return true; });
    prop(s, 'State', function () { return 1; });
    return com('ADODB.Stream', s);
  }
  function xmlElement(tag) {
    var dt = '', txt = '', bin = null;
    var e = { nodeName: str(tag), tagName: str(tag), appendChild: function (c) { return c; }, setAttribute: function () {}, getAttribute: function () { return ''; },
      childNodes: coll([]), attributes: coll([]) };
    prop(e, 'dataType', function () { return dt; }, function (v) { dt = low(v); });
    prop(e, 'text', function () { return bin !== null && dt === 'bin.base64' ? bin.__bytes : txt; }, function (v) { txt = str(v); bin = null; });
    prop(e, 'nodeTypedValue',
      function () { if (dt === 'bin.base64') { return bin !== null ? bin : bytes(txt.replace(/\s+/g, '')); } if (dt === 'bin.hex') { return bytes(hexToB64(txt)); } return txt; },
      function (v) { if (isBytes(v)) { bin = v; txt = v.__bytes; } else { txt = str(v); bin = null; } });
    return com('IXMLDOMElement', e);
  }
  function xmldom() {
    return com('DOMDocument', { createElement: function (t) { return xmlElement(t); }, createNode: function (k, t) { return xmlElement(t); },
      loadXML: function () { return true; }, load: function (u) { rec('fetch', 'GET ' + str(u), '', '', ''); return true; }, async: false,
      documentElement: xmlElement('root'), selectSingleNode: function () { return xmlElement('node'); }, selectNodes: function () { return coll([]); },
      setProperty: function () {}, parseError: com('parseError', { errorCode: 0, reason: '' }), xml: '' });
  }
  function shellApp() {
    return com('Shell.Application', {
      Shell{~}Execute: function (f, a) { rec('launch', (str(f) + ' ' + str(a)).replace(/\s+$/, ''), '', '', ''); },
      Open: function (f) { rec('launch', str(f), '', '', ''); }, Explore: function () {},
      Namespace: function (x) { return folderObj(typeof x === 'number' ? (x === 7 ? SPECIAL.startup : x === 26 ? ENV.appdata : x === 28 ? ENV.localappdata : ENV.temp) : expand(x)); },
      Windows: function () { return coll([]); }, MinimizeAll: function () {},
      ServiceStart: function (n) { rec('launch', 'net start ' + str(n), '', '', ''); return true; },
      IsServiceRunning: function () { return false; }, CanStartStopService: function () { return true; }
    });
  }
  var WMIROWS = {
    win32_computersystem: [{ Model: 'OptiPlex 7090', Manufacturer: 'Dell Inc.', TotalPhysicalMemory: '17179869184', NumberOfLogicalProcessors: 8,
      NumberOfProcessors: 1, Domain: 'WORKGROUP', UserName: HOST + '\\user', Name: HOST, PartOfDomain: false }],
    win32_bios: [{ SerialNumber: '7Q2M4KD', Manufacturer: 'Dell Inc.', Version: 'DELL   - 1072009', SMBIOSBIOSVersion: '1.20.0' }],
    win32_operatingsystem: [{ Caption: 'Microsoft Windows 11 Pro', Version: '10.0.26100', BuildNumber: '26100', OSArchitecture: '64-bit', CSName: HOST,
      TotalVisibleMemorySize: '16777216', Locale: '040c', OSLanguage: 1036 }],
    win32_processor: [{ Name: '11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz', NumberOfCores: 8, NumberOfLogicalProcessors: 16, Manufacturer: 'GenuineIntel' }],
    win32_diskdrive: [{ Model: 'Samsung SSD 980 1TB', Size: '1000202273280', InterfaceType: 'SCSI' }],
    win32_videocontroller: [{ Name: 'Intel(R) UHD Graphics 750', Caption: 'Intel(R) UHD Graphics 750', AdapterRAM: 1073741824 }],
    antivirus{~}product: [{ displayName: 'Windows Defender', productState: 397568 }],
    win32_networkadapterconfiguration: [{ IPEnabled: true, MACAddress: '3C:7C:3F:12:9A:4E', IPAddress: ['192.168.1.24'], Description: 'Intel(R) Ethernet Connection I219-V' }],
    win32{~}_process: [{ Name: 'explorer.exe', ProcessId: 5120, CommandLine: 'C:\\Windows\\explorer.exe' }, { Name: 'wscript.exe', ProcessId: 6624, CommandLine: 'wscript.exe' }]
  };
  function wmiRows(q) {
    var m = /from\s+(\w+)/i.exec(str(q)), rows = m ? WMIROWS[m[1].toLowerCase()] : null, out = [];
    if (rows) { for (var i = 0; i < rows.length; i++) { out.push(com('SWbemObject', rows[i])); } }
    return coll(out);
  }
  function wmiClass(path) {
    return com('SWbemObject', {
      Create: function (c) { rec('launch', str(c), '', '', ''); return 0; },
      SpawnInstance_: function () { return com('SWbemObject', { ShowWindow: 1 }); },
      Methods_: coll([]), Properties_: coll([]), Path_: com('SWbemObjectPath', { Class: str(path) }),
      ExecMethod_: function (m) { rec('wmi', 'method ' + str(path) + '.' + str(m), '', '', ''); return com('SWbemObject', { ReturnValue: 0 }); },
      Put_: function () { rec('wmi', 'put ' + str(path), '', '', ''); }, Delete_: function () {}
    });
  }
  function wmiService() {
    return com('SWbemServices', {
      ExecQuery: function (q) { rec('wmi', str(q), '', '', ''); return wmiRows(q); },
      InstancesOf: function (c) { rec('wmi', 'select * from ' + str(c), '', '', ''); return wmiRows('from ' + str(c)); },
      Get: function (p) { rec('wmi', 'get ' + str(p), '', '', ''); return wmiClass(p); },
      ExecMethod: function (p, m) { rec('wmi', 'method ' + str(p) + '.' + str(m), '', '', ''); return com('SWbemObject', { ReturnValue: 0 }); },
      ExecNotificationQuery: function (q) { rec('wmi', str(q), '', '', ''); return coll([]); },
      Security_: com('SWbemSecurity', { ImpersonationLevel: 3 })
    });
  }
  function network() {
    return com('WScript.Network', { UserName: 'user', ComputerName: HOST, UserDomain: HOST,
      MapNetworkDrive: function (d, p) { rec('wmi', 'map ' + str(d) + ' ' + str(p), '', '', ''); }, RemoveNetworkDrive: function () {},
      EnumNetworkDrives: function () { return coll([]); }, EnumPrinterConnections: function () { return coll([]); },
      AddWindowsPrinterConnection: function () {}, SetDefaultPrinter: function () {} });
  }
  function dict() {
    var keys = [], vals = [], cmp = 0;
    function idx(k) { for (var i = 0; i < keys.length; i++) { if (keys[i] === k || (cmp === 1 && low(keys[i]) === low(k))) { return i; } } return -1; }
    var d = {
      Add: function (k, v) { if (idx(k) >= 0) { throw new Error('Cette clé est déjà associée à un élément de cette collection'); } keys.push(k); vals.push(v); },
      Exists: function (k) { return idx(k) >= 0; },
      Item: function (k) { var i = idx(k); return i >= 0 ? vals[i] : undefined; },
      Items: function () { return vals.slice(); }, Keys: function () { return keys.slice(); },
      Remove: function (k) { var i = idx(k); if (i >= 0) { keys.splice(i, 1); vals.splice(i, 1); } },
      RemoveAll: function () { keys = []; vals = []; }
    };
    prop(d, 'Count', function () { return keys.length; });
    prop(d, 'CompareMode', function () { return cmp; }, function (v) { cmp = v | 0; });
    return com('Scripting.Dictionary', d);
  }
  function taskService() {
    function definition() {
      var list = [];
      var actions = { Create: function () { var a = { Path: '', Arguments: '', WorkingDirectory: '', Id: '' }; list.push(a); return com('ExecAction', a); }, __list: list };
      prop(actions, 'Count', function () { return list.length; });
      var trig = { Create: function () { return com('Trigger', { StartBoundary: '', EndBoundary: '', Enabled: true, Id: '', Delay: '', UserId: '',
        Repetition: com('Repetition', { Interval: '', Duration: '' }) }); } };
      return com('TaskDefinition', { Actions: com('Actions', actions), Triggers: com('Triggers', trig),
        Settings: com('TaskSettings', { Enabled: true, Hidden: false, StartWhenAvailable: true, DisallowStartIfOnBatteries: false, StopIfGoingOnBatteries: false, ExecutionTimeLimit: '' }),
        RegistrationInfo: com('RegistrationInfo', { Description: '', Author: '' }), Principal: com('Principal', { UserId: '', LogonType: 0, RunLevel: 0 }),
        XmlText: '', __list: list });
    }
    function folder(p) {
      return com('TaskFolder', {
        Path: str(p),
        RegisterTask{~}Definition: function (name, def) {
          var cmd = '';
          try { var l = def.__list; for (var i = 0; i < l.length; i++) { cmd += str(l[i].Path) + ' ' + str(l[i].Arguments) + ' ; '; } } catch (e) {}
          rec('task', str(name) + ' : ' + cmd, '', '', '');
          return com('RegisteredTask', { Name: str(name), Run: function () { rec('launch', cmd, '', '', ''); } });
        },
        RegisterTask: function (name, xml) { rec('task', str(name) + ' : ' + str(xml).slice(0, 4000), '', '', ''); return com('RegisteredTask', {}); },
        GetTask: function () { return com('RegisteredTask', {}); }, GetTasks: function () { return coll([]); },
        GetFolder: function (q) { return folder(q); }, CreateFolder: function (q) { return folder(q); }, DeleteTask: function () {}
      });
    }
    return com('Schedule.Service', { Connect: function () {}, GetFolder: function (p) { return folder(p); }, NewTask: function () { return definition(); }, Connected: true });
  }
  function create(name) {
    var n = str(name), l = n.toLowerCase().replace(/\s+/g, '');
    rec('object', n, '', '', '');
    function is(p) { return l === p || l.indexOf(p + '.') === 0; }
    if (is('wscript{~}.shell')) { return wshell(); }
    if (is('wscript.net{~}work')) { return network(); }
    if (is('scripting.filesystem{~}object')) { return fso(); }
    if (is('scripting.dictionary')) { return dict(); }
    if (is('msxml2.xml{~}http') || is('microsoft.xml{~}http') || is('msxml2.serverxml{~}http') || is('winhttp.winhttp{~}request')) { return http(n); }
    if (is('adodb{~}.stream')) { return adodb(); }
    if (is('microsoft.xml{~}dom') || is('msxml2.dom{~}document') || is('msxml.dom{~}document') || is('msxml2.freethreadeddom{~}document')) { return xmldom(); }
    if (is('shell{~}.application')) { return shellApp(); }
    if (is('schedule{~}.service')) { return taskService(); }
    if (is('wbemscripting.swbem{~}locator')) { return com('SWbemLocator', { ConnectServer: function () { return wmiService(); }, Security_: com('SWbemSecurity', {}) }); }
    return any(n);
  }
  function getObject(path, cls) {
    var p = str(path), l = low(p), m;
    rec('object', 'GetObject(' + p + (cls ? ', ' + str(cls) : '') + ')', '', '', '');
    if (l.indexOf('script:') === 0) { rec('remote', 'GET ' + p.slice(7), '', '', ''); return any('scriptlet'); }
    if (l.indexOf('win{~}mgmts') === 0) { m = /:(win32_\w+)\s*$/i.exec(p); return m ? wmiClass(m[1]) : wmiService(); }
    if (!p && cls) { return create(cls); }
    return any(p);
  }
  var args = coll([]);
  args.Named = named(function () { return undefined; });
  args.Named.Exists = function () { return false; };
  args.Unnamed = coll([]);
  args.Count = function () { return 0; };
  args.count = args.Count;
  var quietStream = com('TextStream', { Write: function () {}, WriteLine: function () {}, WriteBlankLines: function () {}, Close: function () {} });
  var wscript = com('WScript', {
    Echo: function () {}, Sleep: function (ms) { slept += Number(ms) || 0; }, Quit: function () { quit(); throw '__rempart_quit__'; },
    Create{~}Object: function (n) { return create(n); }, GetObject: function (p, c) { return getObject(p, c); },
    ConnectObject: function () {}, DisconnectObject: function () {},
    Arguments: args, ScriptFullName: SELFPATH, ScriptName: SELFNAME, FullName: 'C:\\Windows\\System32\\wscript.exe', Name: 'Windows Script Host',
    Path: 'C:\\Windows\\System32', Version: '5.812', BuildVersion: 22955, Interactive: true, Timeout: 0,
    StdOut: quietStream, StdErr: quietStream, StdIn: reader('')
  });
  g.WScript = wscript;
  g.WSH = wscript;
  g.ActiveX{~}Object = function (n) { return create(n); };
  g.GetObject = function (p, c) { return getObject(p, c); };
  g.ScriptEngine = function () { return 'JScript'; };
  g.ScriptEngineMajorVersion = function () { return 5; };
  g.ScriptEngineMinorVersion = function () { return 8; };
  g.ScriptEngineBuildVersion = function () { return 16384; };
  g.Enumerator = function (c) {
    var items = c && Array.isArray(c.__items) ? c.__items : (Array.isArray(c) ? c : []), i = 0;
    this.atEnd = function () { return i >= items.length; };
    this.item = function () { return items[i]; };
    this.moveNext = function () { i++; };
    this.moveFirst = function () { i = 0; };
  };
  g.VBArray = function (a) {
    var arr = Array.isArray(a) ? a : [];
    this.toArray = function () { return arr; };
    this.ubound = function () { return arr.length - 1; };
    this.lbound = function () { return 0; };
    this.getItem = function (i) { return arr[i]; };
    this.dimensions = function () { return 1; };
  };
  var nativeEval = g.eval;
  g.eval = function (c) { if (typeof c === 'string') { rec('code', '', '', '', c.slice(0, 2000000)); } return nativeEval(c); };
  var NativeFunction = g.Function;
  var F = function () {
    var a = Array.prototype.slice.call(arguments);
    if (a.length > 0) { rec('code', '', '', '', str(a[a.length - 1]).slice(0, 2000000)); }
    return NativeFunction.apply(null, a);
  };
  F.prototype = NativeFunction.prototype;
  g.Function = F;
  try { NativeFunction.prototype.constructor = F; } catch (e) {}
  try { delete g.__rec; delete g.__quit; delete g.__textToB64; delete g.__b64ToText; delete g.__joinB64; delete g.__hexToB64; delete g.__self; } catch (e) {}
})(this);
""";
}
