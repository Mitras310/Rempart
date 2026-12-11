using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows.Media;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.Views;

namespace Rempart.UI.ViewModels;

/// <summary>Colonnes et décor des tableaux « Réseau », « Fichiers », « Éclairs », « Services », « Démarrage » et « Pilotes ».</summary>
internal static class MonitorTables
{
    private static readonly TrustToTextConverter TrustText = new();
    private static readonly TrustToBrushConverter TrustBrush = new();

    public static string Trust(TrustLevel t) => TrustText.Convert(t, typeof(string), "", Loc.Culture) as string ?? "";

    public static Brush? TrustColor(TrustLevel t) => TrustBrush.Convert(t, typeof(Brush), "", Loc.Culture) as Brush;

    public static string Time(DateTime utc) => DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime() is var l && l.Date == DateTime.Today ? l.ToString("HH:mm:ss") : l.ToString("dd/MM HH:mm:ss");

    public static string Duration(double ms) => ms < 1000 ? $"{ms:0} ms" : ms < 60_000 ? $"{(ms / 1000).ToString("0.0", Loc.Culture)} s" : ms < 3_600_000 ? $"{ms / 60_000:0} min" : $"{(ms / 3_600_000).ToString("0.0", Loc.Culture)} h";

    private static TableColumn C<T>(string id, string header, double width, Func<T, string> text, Func<T, object?>? value = null, bool visible = true, bool right = false, bool mono = false,
        double unit = 0, Func<T, Brush?>? color = null, string tip = "", params string[] aliases) => new()
    {
        Id = id,
        Header = header,
        Width = width,
        Text = o => text((T)o),
        Value = value is null ? null : o => value((T)o),
        Visible = visible,
        Right = right,
        Mono = mono,
        Descending = right,
        PlainUnit = unit,
        Color = color is null ? null : o => color((T)o),
        Tip = tip,
        Aliases = aliases
    };

    private static Brush? Red => Res.Brush("DangerBrush");
    private static Brush? Orange => Res.Brush("WarningBrush");
    private static Brush? Green => Res.Brush("AccentBrush");
    private static Brush? Muted => Res.Brush("TextMutedBrush");

    /// <summary>Actions communes sur un fichier.</summary>
    public static IEnumerable<TableAction> FileActions(MainViewModel shell, string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            yield break;
        }

        yield return new TableAction { Text = "Ouvrir l'emplacement", Glyph = "", Run = () => Do(() => ShellActions.ShowInExplorer(path)) };
        yield return new TableAction { Text = "Analyser avec Rempart", Glyph = "", Run = () => shell.ActivityPage.ScanFileAsync(path) };
        yield return new TableAction { Text = "Propriétés du fichier", Glyph = "", Run = () => Do(() => ShellActions.Properties(path)) };
        yield return new TableAction { Text = "Copier le chemin", Glyph = "", Run = () => Do(() => ClipText.Copy(path)) };
    }

    public static System.Threading.Tasks.Task Do(Action action)
    {
        action();
        return System.Threading.Tasks.Task.CompletedTask;
    }

    // ------------------------------------------------------------------ Réseau

    public static string ConnectionKey(NetConnection c) => $"{c.Protocol}|{c.LocalAddress}|{c.LocalPort}|{c.RemoteAddress}|{c.RemotePort}|{c.Pid}";

    public static TableModel Connections(MainViewModel shell, string id)
    {
        var table = new TableModel(id, new[]
        {
            C<NetConnection>("nom", "Programme", 220, c => c.Name.Length > 0 ? c.Name : c.Pid == 4 ? "Système" : $"PID {c.Pid}", aliases: new[] { "nom", "programme" }),
            C<NetConnection>("pid", "PID", 62, c => c.Pid.ToString(), c => (double)c.Pid, right: true),
            C<NetConnection>("proto", "Protocole", 84, c => c.Protocol, aliases: new[] { "protocole" }),
            C<NetConnection>("sens", "Sens", 84, c => c.Listening ? "Écoute" : c.Incoming ? "Entrant" : "Sortant", color: c => c.Incoming || c.Listening ? Orange : null),
            C<NetConnection>("distant", "Adresse distante", 210, c => c.RemoteAddress.Length > 0 ? c.RemoteAddress : "—", mono: true, aliases: new[] { "distant", "adresse", "ip" }),
            C<NetConnection>("port", "Port distant", 90, c => c.RemotePort > 0 ? c.RemotePort.ToString() : "", c => (double)c.RemotePort, right: true),
            C<NetConnection>("zone", "Où", 100, c => c.Zone, color: c => c.Zone == "Internet" ? Res.Brush("InfoBrush") : Muted, aliases: new[] { "zone", "ou" }),
            C<NetConnection>("etat", "État", 110, c => c.State, aliases: new[] { "etat" }),
            C<NetConnection>("local", "Adresse locale", 160, c => c.LocalAddress, visible: false, mono: true),
            C<NetConnection>("portlocal", "Port local", 86, c => c.LocalPort.ToString(), c => (double)c.LocalPort, right: true),
            C<NetConnection>("envoye", "Envoyé", 90, c => c.Sent > 0 ? BytesConverter.Format(c.Sent) : "", c => (double)c.Sent, right: true, unit: 1024),
            C<NetConnection>("recu", "Reçu", 90, c => c.Received > 0 ? BytesConverter.Format(c.Received) : "", c => (double)c.Received, right: true, unit: 1024),
            C<NetConnection>("signature", "Signature", 110, c => Trust(c.Trust), color: c => TrustColor(c.Trust)),
            C<NetConnection>("editeur", "Éditeur", 170, c => c.Signer ?? "", visible: false, aliases: new[] { "editeur" }),
            C<NetConnection>("chemin", "Emplacement", 320, c => c.Path, visible: false, mono: true, aliases: new[] { "chemin" })
        }, o => ConnectionKey((NetConnection)o), "nom")
        {
            SearchTip = "Chercher un programme, une adresse, un port… ou « zone:internet », « port:443 », « signature:non »",
            Decorate = (row, o) => row.Icon = IconCache.Get(((NetConnection)o).Path)
        };
        table.AddBuiltIn(("Internet", "zone:internet"), ("Portes ouvertes", "sens:ecoute"), ("Entrants", "sens:entrant"), ("Non signés", "signature:\"non signé\""), ("Gros transferts", "envoye>1mo ou recu>5mo"));
        table.Menu = items =>
        {
            var list = items.Cast<NetConnection>().ToList();
            var first = list[0];
            var actions = new List<TableAction>();
            var closable = list.Where(c => !c.Listening && c.Protocol.StartsWith("TCP", StringComparison.Ordinal) && !c.RemoteAddress.Contains(':')).ToList();
            actions.Add(new TableAction
            {
                Text = closable.Count > 1 ? $"Couper ces {closable.Count} connexions" : "Couper cette connexion",
                Glyph = "",
                Danger = true,
                Tip = closable.Count == 0 ? "Seules les connexions TCP en IPv4 peuvent être coupées une par une. Pour les autres, bloquez le programme ou l'adresse." : "",
                Run = closable.Count == 0 ? null : () => shell.Firewall.CloseConnectionsAsync(closable)
            });
            if (first.Path.Length > 0)
            {
                actions.Add(new TableAction { Text = $"Réseau de {first.Name}", Glyph = "", Children = shell.Firewall.PolicyActions(list.Select(c => c.Path)) });
            }

            if (first.RemoteAddress.Length > 0 && first.Zone != "Ce PC")
            {
                actions.Add(new TableAction { Text = $"Bloquer l'adresse {first.RemoteAddress}", Glyph = "", Danger = true, Run = () => shell.Firewall.BlockAddressAsync(first.RemoteAddress, "") });
                actions.Add(new TableAction { Text = $"Bloquer cette adresse pour {first.Name} seulement", Glyph = "", Run = first.Path.Length == 0 ? null : () => shell.Firewall.BlockAddressAsync(first.RemoteAddress, first.Path) });
            }

            actions.Add(TableAction.Line);
            actions.Add(new TableAction { Text = "Voir le processus", Glyph = "", Run = () => Do(() => shell.ActivityPage.ShowProcess(first.Pid)) });
            actions.Add(new TableAction { Text = "Copier l'adresse", Glyph = "", Run = () => Do(() => ClipText.Copy(first.RemoteAddress)) });
            actions.Add(new TableAction { Text = "N'afficher que ce programme", Glyph = "", Run = () => Do(() => table.Query = $"nom:\"{first.Name}\"") });
            actions.Add(TableAction.Line);
            actions.AddRange(FileActions(shell, first.Path));
            return actions;
        };
        return table;
    }

    // ------------------------------------------------------------------ Fichiers

    public static TableModel Files(MainViewModel shell)
    {
        static string Op(FileOperation o) => o switch { FileOperation.Create => "Créé", FileOperation.Delete => "Supprimé", FileOperation.Rename => "Renommé", _ => "Ouvert" };
        var table = new TableModel("fichiers", new[]
        {
            C<FileEvent>("fichier", "Fichier", 300, f => Path.GetFileName(f.Path), aliases: new[] { "fichier", "nom" }),
            C<FileEvent>("heure", "Heure", 84, f => Time(f.Utc), f => (double)f.Id, right: true),
            C<FileEvent>("action", "Action", 90, f => Op(f.Operation), color: f => f.Operation switch { FileOperation.Delete => Red, FileOperation.Create => Green, FileOperation.Rename => Orange, _ => Muted }),
            C<FileEvent>("programme", "Programme", 180, f => f.Process, aliases: new[] { "programme", "prog" }),
            C<FileEvent>("pid", "PID", 62, f => f.Pid.ToString(), f => (double)f.Pid, right: true),
            C<FileEvent>("fois", "Fois", 56, f => f.Count > 1 ? $"×{f.Count}" : "", f => (double)f.Count, right: true),
            C<FileEvent>("type", "Type", 70, f => Path.GetExtension(f.Path), aliases: new[] { "type", "ext" }),
            C<FileEvent>("dossier", "Dossier", 420, f => Path.GetDirectoryName(f.Path) ?? "", mono: true, aliases: new[] { "dossier" })
        }, o => ((FileEvent)o).Id.ToString(), "heure", true)
        {
            SearchTip = "Chercher un fichier, un dossier, un programme… ou « type:exe », « action:supprime »",
            Decorate = (row, o) => row.Fresh = DateTime.UtcNow - ((FileEvent)o).Utc < TimeSpan.FromSeconds(2)
        };
        table.AddBuiltIn(("Programmes créés", "action:cree type:exe ou action:cree type:dll ou action:cree type:sys"), ("Scripts créés", "action:cree type:ps1 ou action:cree type:bat ou action:cree type:vbs ou action:cree type:js"),
            ("Suppressions", "action:supprime"), ("Téléchargements", "dossier:downloads"), ("Mes documents", "dossier:documents ou dossier:desktop ou dossier:pictures"));
        table.Menu = items =>
        {
            var first = (FileEvent)items[0];
            var actions = new List<TableAction>
            {
                new() { Text = "N'afficher que ce programme", Glyph = "", Run = () => Do(() => table.Query = $"programme:\"{first.Process}\"") },
                new() { Text = "N'afficher que ce dossier", Glyph = "", Run = () => Do(() => table.Query = $"dossier:\"{Path.GetDirectoryName(first.Path)}\"") },
                new() { Text = "Masquer ce programme", Glyph = "", Run = () => Do(() => table.Query = $"{table.Query} -programme:\"{first.Process}\"".Trim()) },
                new() { Text = "Voir le processus", Glyph = "", Run = () => Do(() => shell.ActivityPage.ShowProcess(first.Pid)) },
                TableAction.Line
            };
            actions.AddRange(FileActions(shell, first.Path));
            return actions;
        };
        return table;
    }

    // ------------------------------------------------------------------ Éclairs

    public static TableModel Ended(MainViewModel shell)
    {
        var table = new TableModel("eclairs", new[]
        {
            C<EndedProcess>("nom", "Programme", 230, p => p.Name, aliases: new[] { "nom", "programme" }),
            C<EndedProcess>("fin", "Terminé à", 110, p => Time(p.EndUtc), p => (double)p.EndUtc.Ticks, right: true),
            C<EndedProcess>("duree", "Durée", 86, p => Duration(p.DurationMs), p => p.DurationMs, right: true, color: p => p.DurationMs < 1000 ? Orange : null, aliases: new[] { "duree" }),
            C<EndedProcess>("parent", "Lancé par", 160, p => p.ParentName.Length > 0 ? p.ParentName : p.ParentPid.ToString(), aliases: new[] { "parent" }),
            C<EndedProcess>("signature", "Signature", 110, p => Trust(p.Trust), color: p => TrustColor(p.Trust)),
            C<EndedProcess>("cmd", "Ligne de commande", 460, p => p.CommandLine, mono: true, aliases: new[] { "cmd", "commande" }),
            C<EndedProcess>("pid", "PID", 62, p => p.Pid.ToString(), p => (double)p.Pid, visible: false, right: true),
            C<EndedProcess>("editeur", "Éditeur", 160, p => p.Signer ?? "", visible: false, aliases: new[] { "editeur" }),
            C<EndedProcess>("chemin", "Emplacement", 320, p => p.Path, visible: false, mono: true, aliases: new[] { "chemin" })
        }, o => $"{((EndedProcess)o).Pid}-{((EndedProcess)o).StartUtc.Ticks}", "fin", true)
        {
            SearchTip = "Chercher un programme, une commande… ou « duree<1s », « parent:chrome »",
            Decorate = (row, o) => row.Icon = IconCache.Get(((EndedProcess)o).Path)
        };
        table.AddBuiltIn(("Moins d'une seconde", "duree<1s"), ("Non signés", "signature:\"non signé\""), ("Lignes de commande", "nom:powershell ou nom:cmd ou nom:wscript ou nom:cscript ou nom:mshta"));
        table.Menu = items =>
        {
            var first = (EndedProcess)items[0];
            var actions = new List<TableAction>
            {
                new() { Text = "Copier la ligne de commande", Glyph = "", Run = () => Do(() => ClipText.Copy(first.CommandLine)) },
                new() { Text = "Toutes les fois où il a tourné", Glyph = "", Run = () => Do(() => table.Query = $"nom:\"{first.Name}\"") },
                new() { Text = "Tout ce que son parent a lancé", Glyph = "", Run = () => Do(() => table.Query = $"parent:\"{first.ParentName}\"") },
                TableAction.Line
            };
            actions.AddRange(FileActions(shell, first.Path));
            return actions;
        };
        return table;
    }

    // ------------------------------------------------------------------ Services

    public static string StartText(string type) => type switch
    {
        "auto" => "Automatique", "delayed" => "Automatique (différé)", "manual" => "Manuel", "disabled" => "Désactivé", "boot" => "Au démarrage", "system" => "Système", _ => type
    };

    public static TableModel Services(MainViewModel shell)
    {
        var table = new TableModel("services", new[]
        {
            C<ServiceItem>("nom", "Service", 320, s => s.DisplayName.Length > 0 ? s.DisplayName : s.Name, aliases: new[] { "nom" }),
            C<ServiceItem>("etat", "État", 100, s => s.State, color: s => s.Running ? Green : Muted, aliases: new[] { "etat" }),
            C<ServiceItem>("demarrage", "Démarrage", 150, s => StartText(s.StartType), color: s => s.StartType == "disabled" ? Muted : null, aliases: new[] { "demarrage" }),
            C<ServiceItem>("pid", "PID", 62, s => s.Pid > 0 ? s.Pid.ToString() : "", s => (double)s.Pid, right: true),
            C<ServiceItem>("compte", "Compte", 150, s => s.Account, aliases: new[] { "compte" }),
            C<ServiceItem>("signature", "Signature", 110, s => Trust(s.Trust), color: s => TrustColor(s.Trust)),
            C<ServiceItem>("editeur", "Éditeur", 160, s => s.Signer ?? "", aliases: new[] { "editeur" }),
            C<ServiceItem>("id", "Nom interne", 160, s => s.Name, visible: false, aliases: new[] { "id" }),
            C<ServiceItem>("desc", "Description", 360, s => s.Description, visible: false, aliases: new[] { "description" }),
            C<ServiceItem>("chemin", "Fichier", 320, s => s.Path, visible: false, mono: true, aliases: new[] { "chemin" }),
            C<ServiceItem>("cmd", "Commande", 320, s => s.Command, visible: false, mono: true, aliases: new[] { "cmd" })
        }, o => ((ServiceItem)o).Name, "nom")
        {
            SearchTip = "Chercher un service… ou « etat:cours », « demarrage:auto », « -signature:microsoft »",
            Decorate = (row, o) =>
            {
                var s = (ServiceItem)o;
                row.Icon = IconCache.Get(s.Path.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) ? null : s.Path);
                row.Badge = s.Locked ? "Protégé" : "";
                row.BadgeBrush = Muted;
                row.BadgeTip = "Windows ou Rempart en dépend : Rempart ne l'arrête pas.";
            }
        };
        table.AddBuiltIn(("En cours", "etat:cours"), ("Pas de Microsoft", "-signature:microsoft"), ("Automatiques arrêtés", "demarrage:automatique etat:arrete"), ("Désactivés", "demarrage:desactive"));
        table.Menu = items =>
        {
            var list = items.Cast<ServiceItem>().ToList();
            var first = list[0];
            Func<System.Threading.Tasks.Task>? Act(string action, bool possible) => possible ? () => shell.ActivityPage.ServiceActionAsync(list, action) : null;
            TableAction Start(string type, string text) => new() { Text = text, Checked = first.StartType == type, Run = Act(type, first.StartType != type) };
            var actions = new List<TableAction>
            {
                new() { Text = "Démarrer", Glyph = "", Run = Act("start", !first.Running) },
                new() { Text = "Arrêter", Glyph = "", Danger = true, Run = Act("stop", first.Running && !first.Locked) },
                new() { Text = "Redémarrer", Glyph = "", Run = Act("restart", first.Running && !first.Locked) },
                new()
                {
                    Text = "Type de démarrage",
                    Glyph = "",
                    Children = new List<TableAction> { Start("auto", "Automatique"), Start("delayed", "Automatique (différé)"), Start("manual", "Manuel"), Start("disabled", "Désactivé") }
                },
                TableAction.Line
            };
            if (first.Pid > 0)
            {
                actions.Add(new TableAction { Text = "Voir le processus", Glyph = "", Run = () => Do(() => shell.ActivityPage.ShowProcess(first.Pid)) });
            }

            actions.Add(new TableAction { Text = "Copier le nom", Glyph = "", Run = () => Do(() => ClipText.Copy(first.Name)) });
            actions.AddRange(FileActions(shell, first.Path));
            return actions;
        };
        return table;
    }

    // ------------------------------------------------------------------ Démarrage

    public static TableModel Startup(MainViewModel shell)
    {
        var table = new TableModel("demarrage", new[]
        {
            C<StartupItem>("nom", "Nom", 280, s => s.Name, aliases: new[] { "nom" }),
            C<StartupItem>("etat", "État", 90, s => s.Enabled ? "Activé" : "Désactivé", color: s => s.Enabled ? Green : Muted, aliases: new[] { "etat" }),
            C<StartupItem>("avis", "Avis de Rempart", 130, s => !s.Judged ? "" : s.Verdict switch { Verdict.Malicious => "Dangereux", Verdict.Suspicious => "Suspect", _ => "Ordinaire" }, s => (double)s.Score,
                color: s => s.Verdict == Verdict.Malicious ? Red : s.Verdict == Verdict.Suspicious ? Orange : Muted, aliases: new[] { "avis" }),
            C<StartupItem>("genre", "Genre", 170, s => s.Category, aliases: new[] { "genre", "categorie" }),
            C<StartupItem>("signature", "Signature", 110, s => Trust(s.Trust), color: s => TrustColor(s.Trust)),
            C<StartupItem>("editeur", "Éditeur", 170, s => s.Signer ?? s.Company, aliases: new[] { "editeur" }),
            C<StartupItem>("raison", "Pourquoi", 300, s => s.Reason, aliases: new[] { "raison" }),
            C<StartupItem>("cmd", "Commande", 380, s => s.Command, mono: true, aliases: new[] { "cmd", "commande" }),
            C<StartupItem>("reglable", "Réglable", 90, s => s.CanToggle ? "Oui" : "Non", s => s.CanToggle, visible: false),
            C<StartupItem>("lieu", "Endroit", 320, s => s.Location, visible: false, mono: true, aliases: new[] { "lieu" }),
            C<StartupItem>("chemin", "Fichier", 320, s => s.Path, visible: false, mono: true, aliases: new[] { "chemin" })
        }, o => ((StartupItem)o).Id, "avis", true)
        {
            SearchTip = "Chercher un programme… ou « avis:suspect », « etat:active », « -editeur:microsoft »",
            Decorate = (row, o) =>
            {
                var s = (StartupItem)o;
                row.Icon = IconCache.Get(s.Path);
                row.Badge = s.CanToggle ? "Réglable" : "";
                row.BadgeBrush = Muted;
                row.BadgeTip = "Vous pouvez l'activer ou le désactiver (clic droit).";
            }
        };
        table.AddBuiltIn(("Réglables", "reglable:oui"), ("À vérifier", "avis:suspect ou avis:dangereux"), ("Pas de Microsoft", "-signature:microsoft"), ("Désactivés", "etat:desactive"),
            ("Tâches planifiées", "genre:tache"), ("Services et pilotes douteux", "genre:service"));
        table.Menu = items =>
        {
            var list = items.Cast<StartupItem>().ToList();
            var first = list[0];
            var toggles = list.Where(s => s.CanToggle).ToList();
            var actions = new List<TableAction>
            {
                new()
                {
                    Text = first.Enabled ? "Désactiver au démarrage" : "Activer au démarrage",
                    Glyph = first.Enabled ? "" : "",
                    Tip = toggles.Count == 0 ? "Cet élément ne se règle pas d'ici (composant de Windows, service, tâche système)." : "",
                    Run = toggles.Count == 0 ? null : () => shell.ActivityPage.ToggleStartupAsync(toggles, !first.Enabled)
                },
                TableAction.Line,
                new() { Text = "Copier la commande", Glyph = "", Run = () => Do(() => ClipText.Copy(first.Command)) },
                new() { Text = "Copier l'endroit", Glyph = "", Run = () => Do(() => ClipText.Copy(first.Location)) }
            };
            actions.AddRange(FileActions(shell, first.Path));
            return actions;
        };
        return table;
    }

    // ------------------------------------------------------------------ Pilotes

    public static TableModel Drivers(MainViewModel shell)
    {
        var table = new TableModel("pilotes", new[]
        {
            C<DriverItem>("nom", "Pilote", 240, d => d.Description.Length > 0 ? d.Description : d.Name, aliases: new[] { "nom" }),
            C<DriverItem>("fichier", "Fichier", 160, d => d.Name, aliases: new[] { "fichier" }),
            C<DriverItem>("signature", "Signature", 130, d => d.Missing ? "Fichier absent" : Trust(d.Trust), color: d => d.Missing ? Orange : TrustColor(d.Trust)),
            C<DriverItem>("editeur", "Éditeur", 200, d => d.Signer ?? d.Company, aliases: new[] { "editeur" }),
            C<DriverItem>("version", "Version", 140, d => d.Version),
            C<DriverItem>("taille", "Taille", 84, d => BytesConverter.Format(d.Size), d => (double)d.Size, right: true, unit: 1024),
            C<DriverItem>("date", "Date du fichier", 110, d => d.FileUtc is { } f ? f.ToLocalTime().ToString("dd/MM/yyyy") : "", d => (double)(d.FileUtc?.Ticks ?? 0), right: true),
            C<DriverItem>("service", "Service", 140, d => d.Service, visible: false),
            C<DriverItem>("chemin", "Emplacement", 380, d => d.Path, mono: true, aliases: new[] { "chemin" })
        }, o => ((DriverItem)o).Path + ((DriverItem)o).Name, "signature")
        {
            SearchTip = "Chercher un pilote… ou « -editeur:microsoft », « signature:non »"
        };
        table.AddBuiltIn(("Pas de Microsoft", "-signature:microsoft"), ("Non signés ou invalides", "signature:\"non signé\" ou signature:invalide ou signature:approuvee"), ("Fichier absent", "signature:absent"));
        table.Menu = items => FileActions(shell, ((DriverItem)items[0]).Path).ToList();
        return table;
    }
}
