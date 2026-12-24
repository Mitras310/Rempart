using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.Views;

namespace Rempart.UI.ViewModels;

/// <summary>Page « Pare-feu » : ce qui sort, ce qui rentre, et qui a le droit.</summary>
public sealed class FirewallViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private readonly DispatcherTimer _timer;
    private FirewallConfig _config = new();
    private FirewallState _state = new();
    private bool _busy, _loaded;
    private int _tick;
    private string _tab = "overview";
    private int _modeMinutes;
    private AppEditor? _app;
    private RuleEditor? _rule;
    private string _newSite = "", _siteSearch = "", _listName = "", _listEntries = "", _usageDays = "1", _error = "";
    private NetIpList? _editedList;
    private string _testProgram = "", _testRemote = "", _testPort = "443", _testResult = "";
    private NetProtocol _testProtocol = NetProtocol.Tcp;
    private bool _testOutgoing = true;
    private NetDirection _listDirection = NetDirection.Both;

    public FirewallViewModel(MainViewModel shell)
    {
        _shell = shell;
        Apps = BuildApps();
        Connections = MonitorTables.Connections(shell, "parefeu-connexions");
        Journal = BuildJournal();
        Usage = BuildUsage();
        Groups = FirewallCatalog.Protections.GroupBy(p => p.Group)
            .Select(g => new ProtectionGroup(g.Key, g.Select(p => new ProtectionLine { Protection = p, Toggled = OnProtection }).ToList())).ToList();
        Modes = new[]
        {
            new ModeCard { Mode = FirewallMode.Normal, Glyph = "", Text = "Tout passe, sauf ce que vous bloquez et les protections activées." },
            new ModeCard { Mode = FirewallMode.Ask, Glyph = "", Text = "Un programme inconnu qui veut sortir est retenu : vous décidez." },
            new ModeCard { Mode = FirewallMode.Strict, Glyph = "", Text = "Seuls les programmes autorisés sortent. Les autres sont refusés en silence." },
            new ModeCard { Mode = FirewallMode.LanOnly, Glyph = "", Text = "Plus d'Internet : seulement la box, l'imprimante, les PC de la maison." },
            new ModeCard { Mode = FirewallMode.Offline, Glyph = "", Text = "Plus aucun trafic, ni entrant ni sortant." }
        };

        ModeCommand = new AsyncCommand(p => SetModeAsync(p is ModeCard m ? m.Mode : FirewallMode.Normal));
        PresetCommand = new AsyncCommand(p => ApplyPresetAsync(p as NetPreset));
        AddAppCommand = new AsyncCommand(AddAppAsync);
        SaveAppCommand = new AsyncCommand(SaveAppAsync);
        ResetAppCommand = new AsyncCommand(() => App is { } a ? SetAppAsync(new AppNetRule { Path = a.Path, Policy = AppNetPolicy.Default }) : Task.CompletedTask);
        CloseAppCommand = new RelayCommand(() =>
        {
            App = null;
            Apps.Selected = null;
        });
        NewRuleCommand = new RelayCommand(p => EditRule(Template(p as string), true));
        EditRuleCommand = new RelayCommand(p =>
        {
            if (p is RuleLine line)
            {
                EditRule(line.Rule, false);
            }
        });
        CopyRuleCommand = new RelayCommand(p =>
        {
            if (p is RuleLine line)
            {
                var copy = Clone(line.Rule);
                copy.Id = Guid.NewGuid().ToString("N");
                copy.CreatedUtc = DateTime.UtcNow;
                copy.Name += " (copie)";
                EditRule(copy, true);
            }
        });
        DeleteRuleCommand = new AsyncCommand(p => DeleteRuleAsync(p as RuleLine));
        UpRuleCommand = new AsyncCommand(p => MoveRuleAsync(p as RuleLine, -1));
        DownRuleCommand = new AsyncCommand(p => MoveRuleAsync(p as RuleLine, 1));
        SaveRuleCommand = new AsyncCommand(SaveRuleAsync);
        CancelRuleCommand = new RelayCommand(() => Rule = null);
        BrowseRuleCommand = new RelayCommand(() =>
        {
            if (Rule is not null && Browse() is { } path)
            {
                Rule.Program = path;
            }
        });
        BrowseTestCommand = new RelayCommand(() => TestProgram = Browse() ?? TestProgram);
        TestCommand = new AsyncCommand(TestAsync);
        AddSiteCommand = new AsyncCommand(AddSiteAsync);
        RemoveSiteCommand = new AsyncCommand(p => EditAsync(c => c.BlockedSites.RemoveAll(s => s.Equals(p as string, StringComparison.OrdinalIgnoreCase))));
        ImportSitesCommand = new AsyncCommand(ImportSitesAsync);
        ClearSitesCommand = new AsyncCommand(ClearSitesAsync);
        NewListCommand = new RelayCommand(() => EditList(new NetIpList(), true));
        EditListCommand = new RelayCommand(p =>
        {
            if (p is IpListLine line)
            {
                EditList(line.List, false);
            }
        });
        ImportListCommand = new AsyncCommand(ImportListAsync);
        ExportListCommand = new RelayCommand(p => ExportList(p as IpListLine));
        DeleteListCommand = new AsyncCommand(p => DeleteListAsync(p as IpListLine));
        SaveListCommand = new AsyncCommand(SaveListAsync);
        CancelListCommand = new RelayCommand(() => EditList(null, false));
        ClearJournalCommand = new AsyncCommand(ClearJournalAsync);
        ExportCommand = new RelayCommand(Export);
        ImportCommand = new AsyncCommand(ImportAsync);
        ResetCommand = new AsyncCommand(ResetAsync);
        OpenTabCommand = new RelayCommand(p => Tab = p as string ?? "overview");

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await TickAsync();
        _timer.Start();
    }

    public ICommand ModeCommand { get; }
    public ICommand PresetCommand { get; }
    public ICommand AddAppCommand { get; }
    public ICommand SaveAppCommand { get; }
    public ICommand ResetAppCommand { get; }
    public ICommand CloseAppCommand { get; }
    public ICommand NewRuleCommand { get; }
    public ICommand EditRuleCommand { get; }
    public ICommand CopyRuleCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand UpRuleCommand { get; }
    public ICommand DownRuleCommand { get; }
    public ICommand SaveRuleCommand { get; }
    public ICommand CancelRuleCommand { get; }
    public ICommand BrowseRuleCommand { get; }
    public ICommand BrowseTestCommand { get; }
    public ICommand TestCommand { get; }
    public ICommand AddSiteCommand { get; }
    public ICommand RemoveSiteCommand { get; }
    public ICommand ImportSitesCommand { get; }
    public ICommand ClearSitesCommand { get; }
    public ICommand NewListCommand { get; }
    public ICommand EditListCommand { get; }
    public ICommand ImportListCommand { get; }
    public ICommand ExportListCommand { get; }
    public ICommand DeleteListCommand { get; }
    public ICommand SaveListCommand { get; }
    public ICommand CancelListCommand { get; }
    public ICommand ClearJournalCommand { get; }
    public ICommand ExportCommand { get; }
    public ICommand ImportCommand { get; }
    public ICommand ResetCommand { get; }
    public ICommand OpenTabCommand { get; }

    // ------------------------------------------------------------------ État

    public TableModel Apps { get; }
    public TableModel Connections { get; }
    public TableModel Journal { get; }
    public TableModel Usage { get; }
    public IReadOnlyList<ProtectionGroup> Groups { get; }
    public IReadOnlyList<ModeCard> Modes { get; }
    public IReadOnlyList<NetPreset> Presets { get; } = FirewallCatalog.Presets;
    public IReadOnlyList<Choice<int>> Durations => RuleEditor.Durations;
    public ObservableCollection<RuleLine> Rules { get; } = new();
    public ObservableCollection<IpListLine> Lists { get; } = new();
    public ObservableCollection<string> Sites { get; } = new();
    public ObservableCollection<PromptLine> Prompts { get; } = new();

    public FirewallConfig Config => _config;
    public FirewallState State => _state;
    public string Error { get => _error; private set => Set(ref _error, value); }

    public string Tab
    {
        get => _tab;
        set
        {
            if (Set(ref _tab, value))
            {
                Run(() => LoadTabAsync(true));
            }
        }
    }

    public bool Enabled { get => _config.Enabled; set => Toggle(c => c.Enabled = value); }
    public bool AllowMicrosoft { get => _config.AllowMicrosoft; set => Toggle(c => c.AllowMicrosoft = value); }
    public bool AllowSigned { get => _config.AllowSigned; set => Toggle(c => c.AllowSigned = value); }
    public bool AllowLan { get => _config.AllowLan; set => Toggle(c => c.AllowLan = value); }
    public bool AskIncoming { get => _config.AskIncoming; set => Toggle(c => c.AskIncoming = value); }
    public bool BlockIncomingInternet { get => _config.BlockIncomingInternet; set => Toggle(c => c.BlockIncomingInternet = value); }
    public bool BlockIncomingLan { get => _config.BlockIncomingLan; set => Toggle(c => c.BlockIncomingLan = value); }
    public bool NotifyThreats { get => _config.NotifyThreats; set => Toggle(c => c.NotifyThreats = value); }
    public bool NotifyBlocked { get => _config.NotifyBlocked; set => Toggle(c => c.NotifyBlocked = value); }
    public bool NotifyNewApps { get => _config.NotifyNewApps; set => Toggle(c => c.NotifyNewApps = value); }
    public bool DetailedJournal { get => _config.DetailedJournal; set => Toggle(c => c.DetailedJournal = value); }
    public bool AutoBlockScanners { get => _config.AutoBlockScanners; set => Toggle(c => c.AutoBlockScanners = value); }
    public bool GuardSecurity { get => _config.GuardSecurity; set => Toggle(c => c.GuardSecurity = value); }

    // Défense active : gardien, riposte aux scanners, journal.
    public string GuardText => string.IsNullOrEmpty(_state.GuardText) ? (_config.GuardSecurity ? "En attente du service" : "Protection anti-sabotage désactivée") : _state.GuardText;
    public string SabotagesText => _state.SabotagesRemoved == 0 ? "Aucune règle de sabotage trouvée" : $"{_state.SabotagesRemoved:N0} règle(s) de sabotage retirée(s)";
    public string ScannersText => _state.ScannersBlocked.ToString("N0", Loc.Culture);
    public string ScannersCaption => !_config.AutoBlockScanners ? "Désactivé : les balayages sont seulement refusés."
        : _state.ScannersBlocked == 0 ? "Aucun balayage de ports repéré." : "Adresses qui balayaient vos ports, bloquées une heure.";
    public string JournalStateText => !string.IsNullOrEmpty(_state.JournalText) ? _state.JournalText
        : _config.DetailedJournal ? "Chaque connexion refusée est notée, avec le programme et l'adresse." : "Journal simplifié : seuls les refus que Windows signale de lui-même apparaissent.";
    public bool GuardAlert => _state.SabotagesRemoved > 0;

    /// <summary>Durée choisie pour le prochain changement de mode (0 = durable).</summary>
    public int ModeMinutes { get => _modeMinutes; set => Set(ref _modeMinutes, value); }

    public string ModeText => !_config.Enabled ? "Désactivé" : Loc.T(NetText.Mode(_config.Mode)) + (_config.ModeUntilUtc is { } u ? Loc.F(" — {0}, puis {1}", Loc.T(NetText.Until(u)), Loc.T(NetText.Mode(_config.ModeAfter))) : "");
    public string StatusText => _state.Error ?? _state.StatusText;
    public bool HasProblem => _loaded && (!_state.Available || _state.Error is not null);
    public bool HasPrompts => Prompts.Count > 0;
    public bool IsAskOrStrict => _config.Mode is FirewallMode.Ask or FirewallMode.Strict;
    public string DownText => LiveChart.Format(_state.ReceivedPerSecond, "o/s");
    public string UpText => LiveChart.Format(_state.SentPerSecond, "o/s");
    public string TodayText => $"{BytesConverter.Format(_state.TodayReceived)} reçus · {BytesConverter.Format(_state.TodaySent)} envoyés";
    public string ConnectionsText => _state.Connections.ToString("N0", Loc.Culture);
    public string BlockedText => _state.BlockedToday.ToString("N0", Loc.Culture);
    public string FilterText => $"{_state.FilterCount:N0} filtres en place dans Windows";
    public double[] DownHistory => _state.History.Select(h => h.Received).ToArray();
    public double[] UpHistory => _state.History.Select(h => h.Sent).ToArray();
    public int BadgeCount => Prompts.Count;

    private bool Watching => _shell.CurrentPageKey == "firewall" && _shell.IsConnected &&
                             System.Windows.Application.Current?.MainWindow is { IsVisible: true } w && w.WindowState != System.Windows.WindowState.Minimized;

    public async Task ActivateAsync()
    {
        await LoadConfigAsync();
        await TickAsync();
        await LoadTabAsync(true);
    }

    private async Task TickAsync()
    {
        if (_busy || !Watching || _shell.DemoMode)
        {
            return;
        }

        _busy = true;
        try
        {
            var state = await _shell.Client.RequestAsync<FirewallState>(IpcCommands.FirewallState);
            if (state is not null)
            {
                Apply(state);
                if (state.Revision != _config.Revision)
                {
                    await LoadConfigAsync();
                }
            }

            _tick++;
            await LoadTabAsync(false);
            Error = "";
        }
        catch (Exception ex)
        {
            Error = ex.Message;
        }
        finally
        {
            _busy = false;
        }
    }

    private async Task LoadConfigAsync()
    {
        if (_shell.IsConnected && await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallGet) is { } config)
        {
            Apply(config);
        }
    }

    private async Task LoadTabAsync(bool force)
    {
        if (!_shell.IsConnected || _shell.DemoMode)
        {
            return;
        }

        switch (Tab)
        {
            case "connections" when force || _tick % 2 == 0:
                Connections.SetItems(await _shell.Client.RequestAsync<List<NetConnection>>(IpcCommands.FirewallConnections) ?? new List<NetConnection>());
                break;
            case "journal" when force || _tick % 3 == 0:
                SetJournal(await _shell.Client.RequestAsync<List<BlockedConnection>>(IpcCommands.FirewallJournal, new CountRequest(800)) ?? new List<BlockedConnection>());
                break;
            case "usage" when force || _tick % 30 == 0:
                SetUsage(await _shell.Client.RequestAsync<List<UsageEntry>>(IpcCommands.FirewallUsage) ?? new List<UsageEntry>());
                break;
        }
    }

    public void Apply(FirewallState state)
    {
        _state = state;
        _loaded = true;
        MergePrompts(state.Prompts);
        foreach (var line in Groups.SelectMany(g => g.Items))
        {
            line.Sync(_config.Protections.Contains(line.Protection.Id), state.Hits.GetValueOrDefault(line.Protection.Id));
        }

        foreach (var line in Rules)
        {
            line.Hits = state.Hits.GetValueOrDefault(line.Rule.Id);
        }

        RefreshApps();
        foreach (string name in new[]
                 {
                     nameof(StatusText), nameof(HasProblem), nameof(HasPrompts), nameof(DownText), nameof(UpText), nameof(TodayText), nameof(ConnectionsText), nameof(BlockedText), nameof(FilterText),
                     nameof(DownHistory), nameof(UpHistory), nameof(BadgeCount), nameof(ModeText),
                     nameof(GuardText), nameof(SabotagesText), nameof(ScannersText), nameof(ScannersCaption), nameof(JournalStateText), nameof(GuardAlert)
                 })
        {
            OnPropertyChanged(name);
        }
    }

    private void MergePrompts(List<NetPrompt> prompts)
    {
        foreach (var gone in Prompts.Where(s => prompts.All(p => p.Id != s.Prompt.Id)).ToList())
        {
            Prompts.Remove(gone);
        }

        foreach (var p in prompts.Where(p => Prompts.All(s => s.Prompt.Id != p.Id)))
        {
            Prompts.Add(new PromptLine(p, AnswerAsync));
        }
    }

    public void Apply(FirewallConfig config)
    {
        _config = config;
        foreach (var m in Modes)
        {
            m.Active = config.Enabled && m.Mode == config.Mode;
        }

        foreach (var line in Groups.SelectMany(g => g.Items))
        {
            line.Sync(config.Protections.Contains(line.Protection.Id), _state.Hits.GetValueOrDefault(line.Protection.Id));
        }

        Rules.Clear();
        for (int i = 0; i < config.Rules.Count; i++)
        {
            var rule = config.Rules[i];
            var line = new RuleLine { Rule = rule, Position = i + 1, Hits = _state.Hits.GetValueOrDefault(rule.Id), Toggled = OnRuleToggled };
            line.Init(rule.Enabled);
            Rules.Add(line);
        }

        Lists.Clear();
        foreach (var list in config.Lists)
        {
            var line = new IpListLine { List = list, Toggled = OnListToggled };
            line.Init(list.Enabled);
            Lists.Add(line);
        }

        FilterSites();
        RefreshApps();
        OnPropertyChanged(string.Empty);
    }

    /// <summary>Change la configuration (relue juste avant : deux fenêtres ne s'écrasent pas).</summary>
    public async Task<bool> EditAsync(Action<FirewallConfig> change)
    {
        if (_shell.DemoMode)
        {
            var demo = _config.Clone();
            change(demo);
            Apply(demo);
            return true;
        }

        var config = await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallGet) ?? throw new InvalidOperationException("Le service ne répond pas.");
        change(config);
        try
        {
            if (await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallSet, config, 60000) is { } saved)
            {
                Apply(saved);
            }

            return true;
        }
        catch
        {
            await LoadConfigAsync(); // l'affichage revient à ce qui est vraiment en place
            throw;
        }
    }

    private void Toggle(Action<FirewallConfig> change)
    {
        if (_loaded || _shell.DemoMode)
        {
            Run(() => EditAsync(change));
        }
    }

    private static void Run(Func<Task> action) => new AsyncCommand(action).Execute(null);

    // ------------------------------------------------------------------ Vue d'ensemble

    private async Task SetModeAsync(FirewallMode mode)
    {
        if (mode == FirewallMode.Offline && ModeMinutes == 0 && !await _shell.ConfirmAsync("Couper tout le réseau ?", "Plus aucun programme n'aura accès au réseau, jusqu'à ce que vous choisissiez un autre mode.", "Couper"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            await EditAsync(c => c.Mode = mode);
            return;
        }

        if (await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallMode, new FirewallModeRequest(mode, ModeMinutes), 60000) is { } config)
        {
            Apply(config);
            ModeMinutes = 0;
            _shell.ShowToast("Pare-feu", "Mode " + ModeText, Severity.Low);
        }
    }

    private async Task ApplyPresetAsync(NetPreset? preset)
    {
        if (preset is null || !await _shell.ConfirmAsync($"Appliquer « {preset.Title} » ?",
                $"{preset.Description}\n\nLe mode, les protections et les options changent. Vos règles, vos programmes, vos listes et vos sites bloqués sont gardés.", "Appliquer"))
        {
            return;
        }

        await EditAsync(c =>
        {
            c.Enabled = true;
            c.Mode = preset.Mode;
            c.ModeUntilUtc = null;
            c.ModeAfter = preset.Mode;
            c.BlockIncomingInternet = preset.BlockIncomingInternet;
            c.BlockIncomingLan = preset.BlockIncomingLan;
            c.AllowLan = preset.AllowLan;
            c.AllowSigned = preset.AllowSigned;
            c.AllowMicrosoft = preset.Id != "paranoid";
            c.AskIncoming = preset.AskIncoming;
            c.Protections = preset.Protections.ToList();
        });
        _shell.ShowToast("Pare-feu", $"Réglage « {preset.Title} » appliqué.", Severity.Low);
    }

    /// <summary>Réponse à une demande : allow, hour, lan, address, block, later.</summary>
    public async Task AnswerAsync(string id, string choice)
    {
        var request = choice switch
        {
            "allow" => new FirewallAnswerRequest(id, AppNetPolicy.Allow, 0, false),
            "hour" => new FirewallAnswerRequest(id, AppNetPolicy.Allow, 60, false),
            "lan" => new FirewallAnswerRequest(id, AppNetPolicy.LanOnly, 0, false),
            "address" => new FirewallAnswerRequest(id, AppNetPolicy.Allow, 0, true),
            "block" => new FirewallAnswerRequest(id, AppNetPolicy.Block, 0, false),
            _ => new FirewallAnswerRequest(id, AppNetPolicy.Default, 0, false)
        };
        if (!_shell.DemoMode && await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallAnswer, request, 60000) is { } config)
        {
            Apply(config);
        }

        if (Prompts.FirstOrDefault(p => p.Prompt.Id == id) is { } shown)
        {
            Prompts.Remove(shown);
        }

        OnPropertyChanged(nameof(HasPrompts));
        OnPropertyChanged(nameof(BadgeCount));
    }

    /// <summary>Demande reçue du service (mode Demander).</summary>
    public void OnPrompt(NetPrompt prompt)
    {
        if (Prompts.All(p => p.Prompt.Id != prompt.Id))
        {
            Prompts.Add(new PromptLine(prompt, AnswerAsync));
        }

        OnPropertyChanged(nameof(HasPrompts));
        OnPropertyChanged(nameof(BadgeCount));
    }

    // ------------------------------------------------------------------ Programmes

    private TableModel BuildApps()
    {
        TableColumn C(string id, string header, double width, Func<AppLine, string> text, Func<AppLine, object?>? value = null, bool visible = true, bool right = false, double unit = 0,
            Func<AppLine, Brush?>? color = null, Func<AppLine, double>? heat = null, params string[] aliases) => new()
        {
            Id = id,
            Header = header,
            Width = width,
            Text = o => text((AppLine)o),
            Value = value is null ? null : o => value((AppLine)o),
            Visible = visible,
            Right = right,
            Descending = right,
            PlainUnit = unit,
            Color = color is null ? null : o => color((AppLine)o),
            Heat = heat is null ? null : o => heat((AppLine)o),
            Aliases = aliases
        };
        static string Rate(double v) => v < 1 ? "0" : BytesConverter.Format((long)v) + "/s";
        static string Size(long v) => v <= 0 ? "" : BytesConverter.Format(v);
        static Brush? Policy(AppLine a) => a.Policy switch { AppNetPolicy.Block => Res.Brush("DangerBrush"), AppNetPolicy.Allow => Res.Brush("AccentBrush"), AppNetPolicy.Default => Res.Brush("TextMutedBrush"), _ => Res.Brush("WarningBrush") };
        var table = new TableModel("parefeu-programmes", new[]
        {
            C("nom", "Programme", 230, a => a.Name, aliases: new[] { "nom", "programme" }),
            C("droits", "Droits", 160, a => NetText.Policy(a.Policy) + (a.Traffic.QuotaReached ? " — quota atteint" : ""), color: Policy, aliases: new[] { "droits" }),
            C("reception", "Réception", 92, a => Rate(a.Traffic.ReceivedPerSecond), a => a.Traffic.ReceivedPerSecond, right: true, unit: 1024, heat: a => Math.Sqrt(a.Traffic.ReceivedPerSecond / (12d * 1024 * 1024)), aliases: new[] { "reception" }),
            C("envoi", "Envoi", 92, a => Rate(a.Traffic.SentPerSecond), a => a.Traffic.SentPerSecond, right: true, unit: 1024, heat: a => Math.Sqrt(a.Traffic.SentPerSecond / (12d * 1024 * 1024)), aliases: new[] { "envoi" }),
            C("jourrecu", "Reçu aujourd'hui", 110, a => Size(a.Traffic.TodayReceived), a => (double)a.Traffic.TodayReceived, right: true, unit: 1024 * 1024, aliases: new[] { "recu" }),
            C("jourenvoye", "Envoyé aujourd'hui", 118, a => Size(a.Traffic.TodaySent), a => (double)a.Traffic.TodaySent, right: true, unit: 1024 * 1024, aliases: new[] { "envoye" }),
            C("connexions", "Connexions", 86, a => a.Traffic.Connections > 0 ? a.Traffic.Connections.ToString() : "", a => (double)a.Traffic.Connections, right: true),
            C("signature", "Signature", 110, a => MonitorTables.Trust(a.Traffic.Trust), color: a => MonitorTables.TrustColor(a.Traffic.Trust)),
            C("regle", "Précisions", 200, a => string.Join(" · ", new[] { a.Rule?.DailyQuotaMB > 0 ? $"{a.Rule.DailyQuotaMB} Mo/jour" : "", NetText.Schedule(a.Rule?.Schedule), NetText.Until(a.Rule?.ExpiresUtc), a.Rule?.Note ?? "" }.Where(s => s.Length > 0)), aliases: new[] { "note" }),
            C("editeur", "Éditeur", 170, a => a.Traffic.Signer ?? "", visible: false, aliases: new[] { "editeur" }),
            C("dernier", "Vu", 110, a => a.Traffic.LastUtc == default ? "" : TimeAgoConverter.Format(a.Traffic.LastUtc), a => (double)a.Traffic.LastUtc.Ticks, visible: false),
            C("chemin", "Emplacement", 320, a => a.Path, visible: false, aliases: new[] { "chemin" })
        }, o => ((AppLine)o).Path.ToLowerInvariant(), "reception", true)
        {
            SearchTip = "Chercher un programme… ou « droits:bloque », « signature:non », « recu>100mo »",
            Decorate = (row, o) => row.Icon = IconCache.Get(((AppLine)o).Path)
        };
        table.AddBuiltIn(("Réglés par vous", "-droits:mode"), ("Bloqués", "droits:bloque"), ("Actifs maintenant", "reception>0,1 ou envoi>0,1"), ("Non signés", "signature:\"non signé\""), ("Gros consommateurs", "recu>100mo ou envoye>50mo"));
        table.SelectionChanged += row =>
        {
            if (row?.Item is AppLine line)
            {
                var editor = new AppEditor();
                editor.Load(line);
                App = editor;
            }
        };
        table.Menu = items =>
        {
            var lines = items.Cast<AppLine>().ToList();
            var actions = PolicyActions(lines.Select(l => l.Path));
            actions.Add(TableAction.Line);
            actions.AddRange(MonitorTables.FileActions(_shell, lines[0].Path));
            return actions;
        };
        table.Delete = items => SetPolicyAsync(items.Cast<AppLine>().Select(a => a.Path), AppNetPolicy.Default);
        return table;
    }

    private void RefreshApps()
    {
        var lines = new Dictionary<string, AppLine>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in _state.Apps.Where(a => a.Path.Length > 0))
        {
            lines[t.Path] = new AppLine { Path = t.Path, Traffic = t };
        }

        foreach (var rule in _config.Apps)
        {
            if (!lines.TryGetValue(rule.Path, out var line))
            {
                lines[rule.Path] = line = new AppLine { Path = rule.Path };
            }

            line.Rule = rule;
        }

        Apps.SetItems(lines.Values);
        if (App is { } editor && lines.TryGetValue(editor.Path, out var current))
        {
            editor.Traffic = $"↓ {LiveChart.Format(current.Traffic.ReceivedPerSecond, "o/s")}   ↑ {LiveChart.Format(current.Traffic.SentPerSecond, "o/s")}   aujourd'hui {BytesConverter.Format(current.Traffic.TodayReceived + current.Traffic.TodaySent)}";
        }
    }

    public AppEditor? App
    {
        get => _app;
        private set
        {
            if (Set(ref _app, value))
            {
                OnPropertyChanged(nameof(HasApp));
            }
        }
    }

    public bool HasApp => App is not null;

    /// <summary>Menu « Réseau » d'un ou plusieurs programmes.</summary>
    public List<TableAction> PolicyActions(IEnumerable<string> programs)
    {
        var paths = programs.Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var current = paths.Count == 1 ? _config.Apps.FirstOrDefault(a => a.Path.Equals(paths[0], StringComparison.OrdinalIgnoreCase))?.Policy ?? AppNetPolicy.Default : (AppNetPolicy?)null;
        TableAction A(AppNetPolicy p, string text, bool danger = false, int minutes = 0) => new()
        {
            Text = text, Danger = danger, Checked = current == p && minutes == 0, Run = paths.Count == 0 ? null : () => SetPolicyAsync(paths, p, minutes)
        };
        return new List<TableAction>
        {
            A(AppNetPolicy.Block, "Tout bloquer", true),
            A(AppNetPolicy.Block, "Bloquer pendant 1 heure", false, 60),
            A(AppNetPolicy.LanOnly, "Réseau local seulement"),
            A(AppNetPolicy.InternetOnly, "Internet seulement"),
            A(AppNetPolicy.OutOnly, "Sortant seulement (personne ne peut le joindre)"),
            A(AppNetPolicy.InOnly, "Entrant seulement"),
            A(AppNetPolicy.Allow, "Toujours autoriser"),
            A(AppNetPolicy.Default, "Selon le mode du pare-feu (retirer la règle)")
        };
    }

    public async Task SetPolicyAsync(IEnumerable<string> paths, AppNetPolicy policy, int minutes = 0)
    {
        var list = paths.Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (list.Count == 0)
        {
            return;
        }

        string name = list.Count == 1 ? Path.GetFileName(list[0]) : $"{list.Count} programmes";
        bool system = list.Any(p => p.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase));
        if (policy == AppNetPolicy.Block && system && !await _shell.ConfirmAsync($"Bloquer le réseau de {name} ?", "C'est un programme de Windows : des fonctions (mises à jour, Wi-Fi, Store…) peuvent cesser de marcher. Vous pourrez revenir en arrière sur la page Pare-feu.", "Bloquer"))
        {
            return;
        }

        foreach (string path in list)
        {
            var known = _config.Apps.FirstOrDefault(a => a.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
            await SetAppAsync(new AppNetRule
            {
                Path = path,
                Policy = policy,
                DailyQuotaMB = policy == AppNetPolicy.Default ? 0 : known?.DailyQuotaMB ?? 0,
                Schedule = policy == AppNetPolicy.Default ? null : known?.Schedule,
                Note = known?.Note ?? "",
                ExpiresUtc = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes) : null
            }, quiet: true);
        }

        _shell.ShowToast("Pare-feu", Loc.F("{0} : {1}{2}.", name, Loc.T(NetText.Policy(policy)).ToLowerInvariant(), minutes > 0 ? Loc.F(" pendant {0} min", minutes) : ""), Severity.Low);
    }

    private async Task SetAppAsync(AppNetRule rule, bool quiet = false)
    {
        if (_shell.DemoMode)
        {
            await EditAsync(c =>
            {
                c.Apps.RemoveAll(a => a.Path.Equals(rule.Path, StringComparison.OrdinalIgnoreCase));
                if (rule.Policy != AppNetPolicy.Default)
                {
                    c.Apps.Add(rule);
                }
            });
        }
        else if (await _shell.Client.RequestAsync<FirewallConfig>(IpcCommands.FirewallApp, new FirewallAppRequest(rule), 60000) is { } config)
        {
            Apply(config);
        }

        if (App is { } editor && editor.Path.Equals(rule.Path, StringComparison.OrdinalIgnoreCase) && Apps.Items.OfType<AppLine>().FirstOrDefault(a => a.Path.Equals(rule.Path, StringComparison.OrdinalIgnoreCase)) is { } line)
        {
            editor.Load(line);
        }

        if (!quiet)
        {
            _shell.ShowToast("Pare-feu", $"{Path.GetFileName(rule.Path)} : {NetText.Policy(rule.Policy).ToLowerInvariant()}.", Severity.Low);
        }
    }

    private Task SaveAppAsync() => App is { } editor ? SetAppAsync(editor.ToRule()) : Task.CompletedTask;

    private Task AddAppAsync()
    {
        if (Browse() is { } path)
        {
            var line = Apps.Items.OfType<AppLine>().FirstOrDefault(a => a.Path.Equals(path, StringComparison.OrdinalIgnoreCase)) ?? new AppLine { Path = path };
            var editor = new AppEditor();
            editor.Load(line);
            App = editor;
        }

        return Task.CompletedTask;
    }

    private static string? Browse()
    {
        var dialog = new OpenFileDialog { Filter = Loc.T("Programmes|*.exe|Tous les fichiers|*.*"), CheckFileExists = true };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }

    // ------------------------------------------------------------------ Connexions et adresses

    public async Task CloseConnectionsAsync(IEnumerable<NetConnection> connections)
    {
        if (_shell.DemoMode)
        {
            return;
        }

        int closed = 0, total = 0;
        foreach (var c in connections)
        {
            total++;
            if (await _shell.Client.RequestAsync<bool>(IpcCommands.FirewallClose, new FirewallCloseRequest(c.LocalAddress, c.LocalPort, c.RemoteAddress, c.RemotePort)))
            {
                closed++;
            }
        }

        _shell.ShowToast("Connexions", closed == total ? $"{closed} connexion{(closed > 1 ? "s" : "")} coupée{(closed > 1 ? "s" : "")}." : $"{closed} sur {total} coupée(s) : seules les connexions TCP en IPv4 peuvent l'être.", closed == total ? Severity.Low : Severity.Medium);
    }

    public async Task BlockAddressAsync(string address, string program)
    {
        await EditAsync(c => c.Rules.Insert(0, new NetRule
        {
            Name = program.Length > 0 ? $"Bloquer {address} pour {Path.GetFileName(program)}" : $"Bloquer {address}",
            Remote = address,
            Program = program,
            Direction = NetDirection.Both,
            Action = NetAction.Block
        }));
        _shell.ShowToast("Pare-feu", $"Adresse {address} bloquée{(program.Length > 0 ? " pour " + Path.GetFileName(program) : "")}.", Severity.Low);
    }

    // ------------------------------------------------------------------ Règles

    public RuleEditor? Rule
    {
        get => _rule;
        private set
        {
            if (Set(ref _rule, value))
            {
                OnPropertyChanged(nameof(HasRule));
            }
        }
    }

    public bool HasRule => Rule is not null;

    private void EditRule(NetRule rule, bool isNew)
    {
        var editor = new RuleEditor();
        editor.Load(rule, isNew);
        Rule = editor;
    }

    /// <summary>Modèles de règles les plus courants.</summary>
    private static NetRule Template(string? name) => name switch
    {
        "program" => new NetRule { Name = "", Direction = NetDirection.Out },
        "port" => new NetRule { Name = "Port bloqué", RemotePorts = "", Protocol = NetProtocol.Tcp },
        "incoming" => new NetRule { Name = "Porte fermée", Direction = NetDirection.In, Protocol = NetProtocol.Tcp, Remote = "Internet" },
        "address" => new NetRule { Name = "Adresse bloquée", Direction = NetDirection.Both },
        "publisher" => new NetRule { Name = "Éditeur bloqué", Program = "éditeur:" },
        "night" => new NetRule { Name = "Pas d'Internet la nuit", Remote = "Internet", Direction = NetDirection.Both, Schedule = new NetSchedule { From = "23:00", To = "07:00" } },
        "allow" => new NetRule { Name = "Exception", Action = NetAction.Allow, Direction = NetDirection.Both },
        _ => new NetRule()
    };

    private async Task SaveRuleAsync()
    {
        if (Rule is not { } editor)
        {
            return;
        }

        var rule = editor.ToRule();
        if (rule is { Action: NetAction.Block, Program.Length: 0, Remote.Length: 0, RemotePorts.Length: 0, LocalPorts.Length: 0, Protocol: NetProtocol.Any } &&
            !await _shell.ConfirmAsync("Bloquer tout le trafic ?", "Cette règle ne vise aucun programme, aucune adresse et aucun port : elle coupe tout.", "Enregistrer quand même"))
        {
            return;
        }

        await EditAsync(c =>
        {
            int at = c.Rules.FindIndex(r => r.Id == rule.Id);
            if (at >= 0)
            {
                c.Rules[at] = rule;
            }
            else
            {
                c.Rules.Insert(0, rule);
            }
        });
        Rule = null;
        _shell.ShowToast("Pare-feu", $"Règle « {rule.Name} » enregistrée.", Severity.Low);
    }

    private async Task DeleteRuleAsync(RuleLine? line)
    {
        if (line is not null && await _shell.ConfirmAsync("Supprimer cette règle ?", line.Rule.Name, "Supprimer"))
        {
            await EditAsync(c => c.Rules.RemoveAll(r => r.Id == line.Rule.Id));
        }
    }

    private Task MoveRuleAsync(RuleLine? line, int by) => line is null ? Task.CompletedTask : EditAsync(c =>
    {
        int at = c.Rules.FindIndex(r => r.Id == line.Rule.Id);
        int to = at + by;
        if (at >= 0 && to >= 0 && to < c.Rules.Count)
        {
            (c.Rules[at], c.Rules[to]) = (c.Rules[to], c.Rules[at]);
        }
    });

    private void OnRuleToggled(RuleLine line, bool on) => Run(() => EditAsync(c =>
    {
        if (c.Rules.FirstOrDefault(r => r.Id == line.Rule.Id) is { } rule)
        {
            rule.Enabled = on;
        }
    }));

    private void OnProtection(ProtectionLine line, bool on) => Run(() => EditAsync(c =>
    {
        c.Protections.Remove(line.Protection.Id);
        if (on)
        {
            c.Protections.Add(line.Protection.Id);
        }
    }));

    private static NetRule Clone(NetRule rule) => JsonSerializer.Deserialize<NetRule>(JsonSerializer.Serialize(rule, IpcProtocol.Json), IpcProtocol.Json)!;

    // ------------------------------------------------------------------ Journal des refus

    private TableModel BuildJournal()
    {
        static TableColumn C(string id, string header, double width, Func<BlockedConnection, string> text, Func<BlockedConnection, object?>? value = null, bool visible = true, bool right = false, bool mono = false, params string[] aliases) => new()
        {
            Id = id, Header = header, Width = width, Text = o => text((BlockedConnection)o), Value = value is null ? null : o => value((BlockedConnection)o), Visible = visible, Right = right, Descending = right, Mono = mono, Aliases = aliases
        };
        var table = new TableModel("parefeu-journal", new[]
        {
            C("nom", "Programme", 200, b => b.Name.Length > 0 ? b.Name : "Système", aliases: new[] { "nom", "programme" }),
            C("heure", "Heure", 118, b => MonitorTables.Time(b.TimestampUtc), b => (double)b.TimestampUtc.Ticks, right: true),
            C("sens", "Sens", 84, b => b.Direction == NetDirection.In ? "Entrant" : "Sortant", aliases: new[] { "sens" }),
            C("proto", "Protocole", 84, b => b.Protocol, aliases: new[] { "protocole" }),
            C("distant", "Adresse distante", 220, b => b.RemoteAddress, mono: true, aliases: new[] { "distant", "adresse", "ip" }),
            C("port", "Port", 66, b => b.Direction == NetDirection.In ? b.LocalPort.ToString() : b.RemotePort.ToString(), b => (double)(b.Direction == NetDirection.In ? b.LocalPort : b.RemotePort), right: true),
            C("raison", "Pourquoi", 260, b => b.Reason, aliases: new[] { "raison" }),
            C("fois", "Fois", 60, b => b.Count > 1 ? $"×{b.Count}" : "", b => (double)b.Count, right: true),
            C("chemin", "Emplacement", 320, b => b.Path, visible: false, mono: true, aliases: new[] { "chemin" })
        }, o => $"{((BlockedConnection)o).Path}|{((BlockedConnection)o).Direction}|{((BlockedConnection)o).RemoteAddress}|{((BlockedConnection)o).RemotePort}|{((BlockedConnection)o).LocalPort}|{((BlockedConnection)o).Reason}", "heure", true)
        {
            SearchTip = "Chercher un programme, une adresse, une raison… ou « sens:entrant », « port:445 »",
            Decorate = (row, o) => row.Icon = IconCache.Get(((BlockedConnection)o).Path)
        };
        table.AddBuiltIn(("Sortants", "sens:sortant"), ("Entrants", "sens:entrant"), ("Répétés", "fois>10"));
        table.Menu = items =>
        {
            var first = (BlockedConnection)items[0];
            var actions = new List<TableAction>();
            // Une menace (adresse dangereuse, programme coupé) est bloquée à part : une règle « Autoriser » n'y changerait rien, on ne la propose pas.
            bool threat = first.RuleId.StartsWith("menace:", StringComparison.Ordinal);
            if (first.Path.Length > 0 && !threat)
            {
                actions.Add(new TableAction { Text = $"Autoriser {first.Name}", Glyph = "", Run = () => SetPolicyAsync(new[] { first.Path }, AppNetPolicy.Allow) });
                actions.Add(new TableAction { Text = $"Réseau de {first.Name}", Glyph = "", Children = PolicyActions(new[] { first.Path }) });
            }

            if (first.RemoteAddress.Length > 0 && !threat)
            {
                actions.Add(new TableAction { Text = $"Autoriser seulement vers {first.RemoteAddress}", Glyph = "", Tip = "Crée une exception placée avant les autres règles.", Run = () => AllowAddressAsync(first) });
            }

            actions.Add(TableAction.Line);
            actions.Add(new TableAction { Text = "N'afficher que ce programme", Glyph = "", Run = () => MonitorTables.Do(() => table.Query = $"nom:\"{first.Name}\"") });
            actions.Add(new TableAction { Text = "Copier l'adresse", Glyph = "", Run = () => MonitorTables.Do(() => ClipText.Copy(first.RemoteAddress)) });
            actions.AddRange(MonitorTables.FileActions(_shell, first.Path));
            return actions;
        };
        return table;
    }

    private async Task AllowAddressAsync(BlockedConnection b)
    {
        int port = b.Direction == NetDirection.In ? b.LocalPort : b.RemotePort;
        if (await EditAsync(c => c.Rules.Insert(0, new NetRule
            {
                Name = $"{(b.Name.Length > 0 ? b.Name : "Tous")} → {b.RemoteAddress}",
                Program = b.Path,
                Remote = b.RemoteAddress,
                RemotePorts = b.Direction == NetDirection.Out && port > 0 ? port.ToString() : "",
                LocalPorts = b.Direction == NetDirection.In && port > 0 ? port.ToString() : "",
                Protocol = b.Protocol.StartsWith("TCP", StringComparison.OrdinalIgnoreCase) ? NetProtocol.Tcp : b.Protocol.StartsWith("UDP", StringComparison.OrdinalIgnoreCase) ? NetProtocol.Udp : NetProtocol.Any,
                Direction = b.Direction,
                Action = NetAction.Allow,
                Note = "Créée depuis le journal"
            })))
        {
            _shell.ShowToast("Pare-feu", "Exception créée (page Règles).", Severity.Low);
        }
    }

    public void SetJournal(IEnumerable<BlockedConnection> items) => Journal.SetItems(items);

    private async Task ClearJournalAsync()
    {
        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.FirewallJournalClear);
        }

        Journal.SetItems(Array.Empty<object>());
    }

    // ------------------------------------------------------------------ Consommation

    private List<UsageEntry> _usage = new();

    private TableModel BuildUsage()
    {
        double max = 1;
        static TableColumn C(string id, string header, double width, Func<UsageLine, string> text, Func<UsageLine, object?>? value = null, bool visible = true, bool right = false, double unit = 0, Func<UsageLine, double>? heat = null, params string[] aliases) => new()
        {
            Id = id, Header = header, Width = width, Text = o => text((UsageLine)o), Value = value is null ? null : o => value((UsageLine)o), Visible = visible, Right = right, Descending = right, PlainUnit = unit, Heat = heat is null ? null : o => heat((UsageLine)o), Aliases = aliases
        };
        double Share(UsageLine u)
        {
            max = Usage?.Items.OfType<UsageLine>().Select(x => (double)x.Total).DefaultIfEmpty(1).Max() ?? 1;
            return u.Total / Math.Max(1, max);
        }

        return new TableModel("parefeu-consommation", new[]
        {
            C("nom", "Programme", 280, u => u.Name, aliases: new[] { "nom" }),
            C("total", "Total", 120, u => BytesConverter.Format(u.Total), u => (double)u.Total, right: true, unit: 1024 * 1024, heat: Share),
            C("recu", "Reçu", 120, u => BytesConverter.Format(u.Received), u => (double)u.Received, right: true, unit: 1024 * 1024),
            C("envoye", "Envoyé", 120, u => BytesConverter.Format(u.Sent), u => (double)u.Sent, right: true, unit: 1024 * 1024, aliases: new[] { "envoye" }),
            C("jours", "Jours d'activité", 120, u => u.Days.ToString(), u => (double)u.Days, right: true),
            C("chemin", "Emplacement", 420, u => u.Path, aliases: new[] { "chemin" })
        }, o => ((UsageLine)o).Path.ToLowerInvariant(), "total", true)
        {
            SearchTip = "Chercher un programme… ou « total>1go »",
            Decorate = (row, o) => row.Icon = IconCache.Get(((UsageLine)o).Path),
            Menu = items =>
            {
                var actions = PolicyActions(items.Cast<UsageLine>().Select(u => u.Path));
                actions.Add(TableAction.Line);
                actions.AddRange(MonitorTables.FileActions(_shell, ((UsageLine)items[0]).Path));
                return actions;
            }
        };
    }

    /// <summary>Période affichée, en jours.</summary>
    public string UsageDays
    {
        get => _usageDays;
        set
        {
            if (Set(ref _usageDays, value))
            {
                ShowUsage();
            }
        }
    }

    public void SetUsage(List<UsageEntry> entries)
    {
        _usage = entries;
        ShowUsage();
    }

    private void ShowUsage()
    {
        string since = DateTime.Today.AddDays(1 - int.Parse(UsageDays)).ToString("yyyy-MM-dd");
        Usage.SetItems(_usage.Where(u => string.CompareOrdinal(u.Day, since) >= 0).GroupBy(u => u.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => new UsageLine(g.Key, Path.GetFileName(g.Key), g.Sum(u => u.Sent), g.Sum(u => u.Received), g.Select(u => u.Day).Distinct().Count())));
        OnPropertyChanged(nameof(UsageTotal));
    }

    public string UsageTotal => Usage.Items.OfType<UsageLine>().ToList() is var l ? $"{BytesConverter.Format(l.Sum(u => u.Received))} reçus · {BytesConverter.Format(l.Sum(u => u.Sent))} envoyés" : "";

    // ------------------------------------------------------------------ Sites bloqués

    public string NewSite { get => _newSite; set => Set(ref _newSite, value); }

    public string SiteSearch
    {
        get => _siteSearch;
        set
        {
            if (Set(ref _siteSearch, value))
            {
                FilterSites();
            }
        }
    }

    public string SiteCount => _config.BlockedSites.Count == 0 ? "Aucun site bloqué" : Loc.Plural(_config.BlockedSites.Count, "{0:N0} site bloqué", "{0:N0} sites bloqués") + (Sites.Count < _config.BlockedSites.Count ? Loc.F(" ({0} affichés)", Sites.Count) : "");

    private void FilterSites()
    {
        Sites.Clear();
        foreach (string site in _config.BlockedSites.Where(s => s.Contains(SiteSearch.Trim(), StringComparison.OrdinalIgnoreCase)).OrderBy(s => s).Take(500))
        {
            Sites.Add(site);
        }

        OnPropertyChanged(nameof(SiteCount));
    }

    private async Task AddSiteAsync()
    {
        var added = NewSite.Split(new[] { ',', ';', ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(FirewallConfig.CleanDomain).Where(d => d.Contains('.')).ToList();
        if (added.Count == 0)
        {
            throw new ArgumentException("Écrivez un nom de site, par exemple exemple.com.");
        }

        await EditAsync(c => c.BlockedSites = c.BlockedSites.Concat(added).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
        NewSite = "";
    }

    private async Task ImportSitesAsync()
    {
        var dialog = new OpenFileDialog { Filter = Loc.T("Listes de sites (texte, hosts)|*.txt;*.hosts;hosts;*.csv|Tous les fichiers|*.*") };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        var sites = File.ReadLines(dialog.FileName).Take(400_000).Select(FirewallConfig.CleanDomain).Where(d => d.Contains('.')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        int room = 20_000 - _config.BlockedSites.Count;
        if (sites.Count == 0)
        {
            throw new ArgumentException("Aucun nom de site reconnu dans ce fichier.");
        }

        if (!await _shell.ConfirmAsync($"Bloquer {Math.Min(sites.Count, room):N0} sites ?", sites.Count > room ? $"La liste contient {sites.Count:N0} sites ; Rempart en garde 20 000 au plus." : Path.GetFileName(dialog.FileName), "Bloquer"))
        {
            return;
        }

        await EditAsync(c => c.BlockedSites = c.BlockedSites.Concat(sites).Distinct(StringComparer.OrdinalIgnoreCase).Take(20_000).ToList());
    }

    private async Task ClearSitesAsync()
    {
        if (_config.BlockedSites.Count > 0 && await _shell.ConfirmAsync("Débloquer tous les sites ?", $"{_config.BlockedSites.Count:N0} sites redeviendront accessibles.", "Débloquer"))
        {
            await EditAsync(c => c.BlockedSites.Clear());
        }
    }

    // ------------------------------------------------------------------ Listes d'adresses

    public bool HasList => _editedList is not null;
    public string ListName { get => _listName; set => Set(ref _listName, value); }
    public string ListEntries { get => _listEntries; set => Set(ref _listEntries, value); }
    public NetDirection ListDirection { get => _listDirection; set => Set(ref _listDirection, value); }
    public IReadOnlyList<Choice<NetDirection>> ListDirections => RuleEditor.Directions;

    private void EditList(NetIpList? list, bool isNew)
    {
        _editedList = list;
        ListName = list is null ? "" : isNew ? "Ma liste" : list.Name;
        ListEntries = list is null ? "" : string.Join(Environment.NewLine, list.Entries);
        ListDirection = list?.Direction ?? NetDirection.Both;
        OnPropertyChanged(nameof(HasList));
    }

    private async Task SaveListAsync()
    {
        if (_editedList is not { } list)
        {
            return;
        }

        var entries = ListEntries.Split('\n').Select(l => l.Split('#')[0].Trim()).Where(l => l.Length > 0).ToList();
        NetAddresses.ParseLenient(entries, out int ignored);
        if (entries.Count == 0)
        {
            throw new ArgumentException("Ajoutez au moins une adresse (par exemple 203.0.113.4 ou 10.0.0.0/8).");
        }

        await EditAsync(c =>
        {
            var target = c.Lists.FirstOrDefault(l => l.Id == list.Id);
            if (target is null)
            {
                target = new NetIpList { Id = list.Id };
                c.Lists.Add(target);
            }

            target.Name = ListName.Trim().Length > 0 ? ListName.Trim() : "Liste";
            target.Entries = entries;
            target.Direction = ListDirection;
        });
        EditList(null, false);
        _shell.ShowToast("Liste enregistrée", ignored > 0 ? $"{ignored} ligne(s) illisible(s) ignorée(s)." : $"{entries.Count:N0} entrée(s).", ignored > 0 ? Severity.Medium : Severity.Low);
    }

    private Task ImportListAsync()
    {
        var dialog = new OpenFileDialog { Filter = Loc.T("Listes d'adresses (texte)|*.txt;*.netset;*.ipset;*.csv|Tous les fichiers|*.*") };
        if (dialog.ShowDialog() == true)
        {
            EditList(new NetIpList { Entries = File.ReadLines(dialog.FileName).Select(l => l.Split('#', ';')[0].Trim()).Where(l => l.Length > 0).Take(50_000).ToList() }, true);
            ListName = Path.GetFileNameWithoutExtension(dialog.FileName);
        }

        return Task.CompletedTask;
    }

    private static void ExportList(IpListLine? line)
    {
        if (line is null)
        {
            return;
        }

        var dialog = new SaveFileDialog { Filter = Loc.T("Texte|*.txt"), FileName = line.Name + ".txt" };
        if (dialog.ShowDialog() == true)
        {
            File.WriteAllLines(dialog.FileName, line.List.Entries);
        }
    }

    private async Task DeleteListAsync(IpListLine? line)
    {
        if (line is not null && await _shell.ConfirmAsync("Supprimer cette liste ?", $"{line.Name} : {line.Summary}", "Supprimer"))
        {
            await EditAsync(c => c.Lists.RemoveAll(l => l.Id == line.List.Id));
        }
    }

    private void OnListToggled(IpListLine line, bool on) => Run(() => EditAsync(c =>
    {
        if (c.Lists.FirstOrDefault(l => l.Id == line.List.Id) is { } list)
        {
            list.Enabled = on;
        }
    }));

    // ------------------------------------------------------------------ Essai

    public string TestProgram { get => _testProgram; set => Set(ref _testProgram, value); }
    public string TestRemote { get => _testRemote; set => Set(ref _testRemote, value); }
    public string TestPort { get => _testPort; set => Set(ref _testPort, value); }
    public string TestResult { get => _testResult; set => Set(ref _testResult, value); }
    public NetProtocol TestProtocol { get => _testProtocol; set => Set(ref _testProtocol, value); }
    public bool TestOutgoing { get => _testOutgoing; set => Set(ref _testOutgoing, value); }
    public IReadOnlyList<Choice<NetProtocol>> TestProtocols => RuleEditor.Protocols;
    public IReadOnlyList<Choice<bool>> TestDirections { get; } = new Choice<bool>[] { new("Sort de ce PC", true), new("Arrive sur ce PC", false) };

    private async Task TestAsync()
    {
        if (!int.TryParse(TestPort.Trim(), out int port) || port is < 0 or > 65535)
        {
            throw new ArgumentException("Le port est un nombre de 0 à 65535.");
        }

        TestResult = _shell.DemoMode ? "Autorisé : aucune règle ne s'y oppose (mode Normal)."
            : await _shell.Client.RequestAsync<string>(IpcCommands.FirewallTest, new FirewallTestRequest(TestProgram.Trim(), TestRemote.Trim(), port, TestProtocol, TestOutgoing)) ?? "";
    }

    // ------------------------------------------------------------------ Sauvegarde

    private void Export()
    {
        var dialog = new SaveFileDialog { Filter = Loc.T("Réglages du pare-feu|*.json"), FileName = $"rempart-pare-feu-{DateTime.Now:yyyy-MM-dd}.json" };
        if (dialog.ShowDialog() == true)
        {
            var copy = _config.Clone();
            copy.Revision = 0;
            File.WriteAllText(dialog.FileName, JsonSerializer.Serialize(copy, new JsonSerializerOptions(IpcProtocol.Json) { WriteIndented = true }), Encoding.UTF8);
            _shell.ShowToast("Réglages enregistrés", Path.GetFileName(dialog.FileName), Severity.Low);
        }
    }

    private async Task ImportAsync()
    {
        var dialog = new OpenFileDialog { Filter = Loc.T("Réglages du pare-feu|*.json") };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        FirewallConfig imported;
        try
        {
            imported = JsonSerializer.Deserialize<FirewallConfig>(File.ReadAllText(dialog.FileName), IpcProtocol.Json) ?? throw new FormatException();
            imported.Validate();
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            throw new InvalidOperationException("Ce fichier n'est pas une sauvegarde du pare-feu de Rempart.");
        }

        if (await _shell.ConfirmAsync("Remplacer tous les réglages du pare-feu ?", $"{imported.Rules.Count} règle(s), {imported.Apps.Count} programme(s), {imported.Lists.Count} liste(s), {imported.BlockedSites.Count} site(s), mode {NetText.Mode(imported.Mode)}.", "Remplacer"))
        {
            await EditAsync(c => Copy(imported, c));
        }
    }

    private async Task ResetAsync()
    {
        if (await _shell.ConfirmAsync("Revenir aux réglages d'origine ?", "Vos règles, vos programmes, vos listes et vos sites bloqués sont effacés. Pensez à les exporter avant.", "Réinitialiser"))
        {
            await EditAsync(c => Copy(FirewallConfig.CreateDefault(), c));
        }
    }

    private static void Copy(FirewallConfig from, FirewallConfig to)
    {
        to.Enabled = from.Enabled;
        to.Mode = from.Mode;
        to.ModeUntilUtc = null;
        to.ModeAfter = from.Mode;
        to.AllowMicrosoft = from.AllowMicrosoft;
        to.AllowSigned = from.AllowSigned;
        to.AllowLan = from.AllowLan;
        to.AskIncoming = from.AskIncoming;
        to.BlockIncomingInternet = from.BlockIncomingInternet;
        to.BlockIncomingLan = from.BlockIncomingLan;
        to.NotifyThreats = from.NotifyThreats;
        to.NotifyBlocked = from.NotifyBlocked;
        to.NotifyNewApps = from.NotifyNewApps;
        to.DetailedJournal = from.DetailedJournal;
        to.AutoBlockScanners = from.AutoBlockScanners;
        to.GuardSecurity = from.GuardSecurity;
        to.Rules = from.Rules;
        to.Apps = from.Apps;
        to.Protections = from.Protections;
        to.Lists = from.Lists;
        to.BlockedSites = from.BlockedSites;
    }
}
