using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Data;
using System.Windows.Input;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Un résultat d'analyse dans la liste : famille expliquée, indices dépliables, case pour les actions groupées.</summary>
public sealed class ScanResultRow : ObservableObject
{
    private readonly Action _changed;
    private bool _isSelected;
    private bool _isExpanded;
    private ScanResult _result;

    public ScanResultRow(ScanResult result, Action changed)
    {
        _result = result;
        _changed = changed;
        (Family, Explanation) = ThreatExplainer.Explain(result.ThreatName);
    }

    public ScanResult Result
    {
        get => _result;
        set
        {
            _result = value;
            OnPropertyChanged(string.Empty);
        }
    }

    public string Path => Result.Path;
    public string FileName => System.IO.Path.GetFileName(Result.Path) is { Length: > 0 } n ? n : Result.Path;
    public string DisplayPath => Result.DisplayPath;
    public string? ThreatName => Result.ThreatName;
    public string Family { get; }
    public string Explanation { get; }
    public Verdict Verdict => Result.Verdict;
    public int Score => Result.Score;
    public string ScoreText => $"{Result.Score}/100";
    public bool Quarantined => Result.Action == ActionTaken.Quarantined;
    public bool Pending => !Quarantined && !Trusted;
    public bool Trusted { get; private set; }
    public bool Malicious => Result.Verdict == Verdict.Malicious;
    public bool HasFindings => Result.Findings.Count > 0;
    public IReadOnlyList<ThreatFinding> Findings => Result.Findings.OrderByDescending(f => f.Score).ToList();
    public string FindingsText => Result.Findings.Count switch { 0 => "", 1 => "1 indice", var n => $"{n} indices" };
    public string SizeText => Result.Size > 0 ? BytesConverter.Format(Result.Size) : "";
    public string Signer => Result.Signer ?? "";
    public TrustLevel Trust => Result.Trust;
    public bool InArchive => Result.InnerPath is not null;

    public string StateText => Quarantined ? "Mis en quarantaine" : Trusted ? "Approuvé" : Malicious ? "À isoler" : "À examiner";

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value && Pending))
            {
                _changed();
            }
        }
    }

    public bool IsExpanded
    {
        get => _isExpanded;
        set => Set(ref _isExpanded, value);
    }

    public void MarkQuarantined()
    {
        _result.Action = ActionTaken.Quarantined;
        IsSelected = false;
        OnPropertyChanged(string.Empty);
    }

    public void MarkTrusted()
    {
        Trusted = true;
        IsSelected = false;
        OnPropertyChanged(string.Empty);
    }
}

/// <summary>Un raccourci d'analyse : un dossier courant ou un disque amovible.</summary>
public sealed record ScanZone(string Name, string Glyph, string Path, string Hint);

public sealed class ScanViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private ScanProgress? _progress;
    private ScanResult? _singleResult;
    private string _filter = "all";
    private string _search = "";
    private DateTime? _lastQuick;
    private DateTime? _lastFull;
    private int _signatures;

    public ScanViewModel(MainViewModel shell)
    {
        _shell = shell;
        ResultsView = new ListCollectionView(Results) { Filter = o => o is ScanResultRow r && Matches(r) };
        Results.CollectionChanged += (_, _) => RaiseResults();

        QuickScanCommand = new AsyncCommand(() => StartAsync(ScanKindDto.Quick, null), () => shell.IsOnline && !IsScanning);
        FullScanCommand = new AsyncCommand(() => StartAsync(ScanKindDto.Full, null), () => shell.IsOnline && !IsScanning);
        CustomScanCommand = new AsyncCommand(PickFolderAndScanAsync, () => shell.IsOnline && !IsScanning);
        ScanFileCommand = new AsyncCommand(PickFileAndScanAsync, () => shell.IsOnline);
        ZoneScanCommand = new AsyncCommand(p => p is ScanZone z ? StartAsync(ScanKindDto.Custom, new List<string> { z.Path }) : Task.CompletedTask,
            p => shell.IsOnline && !IsScanning && p is ScanZone);
        CancelCommand = new AsyncCommand(CancelAsync, () => IsScanning);
        QuarantineResultCommand = new AsyncCommand(p => QuarantineAsync(RowsOf(p)));
        ExcludeResultCommand = new AsyncCommand(p => TrustAsync(RowsOf(p)));
        QuarantineSelectedCommand = new AsyncCommand(() => QuarantineAsync(Results.Where(r => r.IsSelected).ToList()), () => SelectedCount > 0);
        TrustSelectedCommand = new AsyncCommand(() => TrustAsync(Results.Where(r => r.IsSelected).ToList()), () => SelectedCount > 0);
        QuarantineAllMaliciousCommand = new AsyncCommand(() => QuarantineAsync(Results.Where(r => r.Pending && r.Malicious).ToList()),
            () => Results.Any(r => r.Pending && r.Malicious));
        SelectAllCommand = new RelayCommand(() =>
        {
            foreach (var r in ResultsView.Cast<ScanResultRow>())
            {
                r.IsSelected = true;
            }
        });
        SelectNoneCommand = new RelayCommand(() =>
        {
            foreach (var r in Results)
            {
                r.IsSelected = false;
            }
        });
        ToggleExpandCommand = new RelayCommand(p =>
        {
            if (p is ScanResultRow r)
            {
                r.IsExpanded = !r.IsExpanded;
            }
        });
        CloseSingleResultCommand = new RelayCommand(() => SingleResult = null);
        QuarantineSingleCommand = new AsyncCommand(QuarantineSingleAsync, () => SingleResult is { Verdict: not Verdict.Clean, Action: not ActionTaken.Quarantined });
        TrustSingleCommand = new AsyncCommand(TrustSingleAsync, () => SingleResult is { Verdict: not Verdict.Clean, Action: not ActionTaken.Quarantined });
        OpenQuarantineCommand = new RelayCommand(() => _shell.Navigate("quarantine"));
        OpenRulesCommand = new RelayCommand(() => _shell.Navigate("rules"));
        RefreshZones();
    }

    public ObservableCollection<ScanResultRow> Results { get; } = new();
    public ListCollectionView ResultsView { get; }
    public ObservableCollection<ScanZone> Zones { get; } = new();

    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand CustomScanCommand { get; }
    public ICommand ScanFileCommand { get; }
    public ICommand ZoneScanCommand { get; }
    public ICommand CancelCommand { get; }
    public ICommand QuarantineResultCommand { get; }
    public ICommand ExcludeResultCommand { get; }
    public ICommand QuarantineSelectedCommand { get; }
    public ICommand TrustSelectedCommand { get; }
    public ICommand QuarantineAllMaliciousCommand { get; }
    public ICommand SelectAllCommand { get; }
    public ICommand SelectNoneCommand { get; }
    public ICommand ToggleExpandCommand { get; }
    public ICommand CloseSingleResultCommand { get; }
    public ICommand QuarantineSingleCommand { get; }
    public ICommand TrustSingleCommand { get; }
    public ICommand OpenQuarantineCommand { get; }
    public ICommand OpenRulesCommand { get; }

    // ------------------------------------------------------------------ État général

    public string HeroTitle
    {
        get
        {
            if (IsScanning)
            {
                return Title;
            }

            if (_lastFull is null && _lastQuick is null)
            {
                return "Aucune analyse pour l'instant";
            }

            return FullOverdue ? "Une analyse complète est recommandée" : "Votre PC a été analysé récemment";
        }
    }

    public string HeroText
    {
        get
        {
            if (_lastFull is null && _lastQuick is null)
            {
                return "La protection en temps réel veille déjà ; une analyse rapide vérifie en plus ce qui tourne et ce qui démarre avec Windows.";
            }

            return FullOverdue
                ? "La dernière analyse complète date de plus d'une semaine. Lancez-la quand vous n'utilisez pas le PC : elle peut prendre un moment."
                : "La protection en temps réel examine en plus chaque fichier ouvert, téléchargé ou lancé.";
        }
    }

    public bool FullOverdue => _lastFull is null || _lastFull < DateTime.UtcNow.AddDays(-7);
    public string LastQuickText => _lastQuick is null ? "jamais" : TimeAgoConverter.Format(_lastQuick);
    public string LastFullText => _lastFull is null ? "jamais" : TimeAgoConverter.Format(_lastFull);
    public string SignaturesText => _signatures > 0 ? _signatures.ToString("N0", Loc.Culture) : "—";

    // ------------------------------------------------------------------ Progression

    public ScanProgress? Progress
    {
        get => _progress;
        private set
        {
            _progress = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsScanning));
            OnPropertyChanged(nameof(HasProgress));
            OnPropertyChanged(nameof(Percent));
            OnPropertyChanged(nameof(PercentText));
            OnPropertyChanged(nameof(IsIndeterminate));
            OnPropertyChanged(nameof(Title));
            OnPropertyChanged(nameof(Elapsed));
            OnPropertyChanged(nameof(CountsText));
            OnPropertyChanged(nameof(SpeedText));
            OnPropertyChanged(nameof(IsCompleted));
            OnPropertyChanged(nameof(HeroTitle));
            OnPropertyChanged(nameof(ResultTitle));
            OnPropertyChanged(nameof(ResultText));
            CommandManager.InvalidateRequerySuggested();
        }
    }

    /// <summary>Captures (--snapshot) : affiche un résultat de démonstration (null pour le refermer).</summary>
    internal void ShowDemoResult(ScanResult? result) => SingleResult = result;

    public ScanResult? SingleResult
    {
        get => _singleResult;
        private set
        {
            if (Set(ref _singleResult, value))
            {
                OnPropertyChanged(nameof(SingleFamily));
                OnPropertyChanged(nameof(SingleExplanation));
                OnPropertyChanged(nameof(SingleIsThreat));
                OnPropertyChanged(nameof(SingleTitle));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string SingleFamily => SingleResult?.ThreatName is { } t ? ThreatExplainer.Explain(t).Family : "";
    public string SingleExplanation => SingleResult?.ThreatName is { } t ? ThreatExplainer.Explain(t).Explanation : "";
    public bool SingleIsThreat => SingleResult is { Verdict: not Verdict.Clean };

    public string SingleTitle => SingleResult switch
    {
        null => "",
        { Skipped: true } s => $"Non analysé : {s.SkipReason}",
        { Error: { Length: > 0 } e } => $"Analyse impossible : {e}",
        { Action: ActionTaken.Quarantined } => "Mis en quarantaine",
        { Verdict: Verdict.Malicious } => "Menace détectée",
        { Verdict: Verdict.Suspicious } => "Fichier suspect",
        _ => "Aucune menace : ce fichier est sain"
    };

    public bool IsScanning => Progress?.State is ScanState.Enumerating or ScanState.Running;
    public bool HasProgress => Progress is not null;
    public bool IsCompleted => Progress?.State is ScanState.Completed or ScanState.Cancelled or ScanState.Failed;
    public bool IsIndeterminate => Progress?.State == ScanState.Enumerating;

    public double Percent => Progress is { TotalFiles: > 0 } p ? Math.Min(100, p.FilesScanned * 100.0 / p.TotalFiles) : IsCompleted ? 100 : 0;
    public string PercentText => IsIndeterminate ? "…" : $"{Percent:0} %";

    public string Title
    {
        get
        {
            if (Progress is null)
            {
                return "";
            }

            string kind = Kind(Progress.Kind);
            return Progress.State switch
            {
                ScanState.Enumerating => $"{kind} : préparation…",
                ScanState.Running => $"{kind} en cours",
                ScanState.Completed => $"{kind} terminée",
                ScanState.Cancelled => $"{kind} annulée",
                ScanState.Failed => $"{kind} échouée",
                _ => kind
            };
        }
    }

    private static string Kind(ScanKind kind) => kind switch
    {
        ScanKind.Quick => "Analyse rapide",
        ScanKind.Full => "Analyse complète",
        _ => "Analyse personnalisée"
    };

    public string Elapsed
    {
        get
        {
            var t = TimeSpan.FromSeconds(Progress?.ElapsedSeconds ?? 0);
            return t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"mm\:ss");
        }
    }

    public string CountsText => Progress is null
        ? ""
        : Progress.TotalFiles > 0
            ? $"{Progress.FilesScanned:N0} / {Progress.TotalFiles:N0}"
            : $"{Progress.FilesScanned:N0}";

    public string SpeedText => Progress is { ElapsedSeconds: > 1 } p ? $"{p.FilesScanned / p.ElapsedSeconds:N0} fichiers/s" : "—";

    // ------------------------------------------------------------------ Résultats

    public string ResultTitle
    {
        get
        {
            if (Progress?.State == ScanState.Cancelled)
            {
                return "Analyse interrompue";
            }

            if (Progress?.State == ScanState.Failed)
            {
                return "L'analyse a échoué";
            }

            int threats = Results.Count(r => r.Malicious);
            int suspects = Results.Count - threats;
            return (threats, suspects) switch
            {
                (0, 0) => "Aucune menace détectée",
                (0, _) => $"{suspects} élément(s) suspect(s) à examiner",
                (_, 0) => $"{threats} menace(s) détectée(s)",
                _ => $"{threats} menace(s) et {suspects} suspect(s)"
            };
        }
    }

    public string ResultText
    {
        get
        {
            if (Progress is null)
            {
                return "";
            }

            string head = Loc.F("{0:N0} fichiers examinés en {1}", Progress.FilesScanned, Elapsed);
            if (Progress.State == ScanState.Cancelled)
            {
                return head + Loc.T(" avant l'arrêt. Ce qui a été trouvé jusque-là est listé ci-dessous.");
            }

            if (Results.Count == 0)
            {
                return head + Loc.T(". Votre système est sain.");
            }

            int pending = Results.Count(r => r.Pending);
            return head + (pending == 0 ? Loc.T(". Tout a été traité.") : Loc.F(". {0} élément(s) attendent votre décision.", pending));
        }
    }

    public string Filter
    {
        get => _filter;
        set
        {
            if (Set(ref _filter, value))
            {
                RefreshView();
            }
        }
    }

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value))
            {
                RefreshView();
            }
        }
    }

    public int ResultCount => Results.Count;
    public int MaliciousCount => Results.Count(r => r.Malicious);
    public int SuspiciousCount => Results.Count(r => !r.Malicious);
    public int PendingCount => Results.Count(r => r.Pending);
    public int QuarantinedCount => Results.Count(r => r.Quarantined);
    public int SelectedCount => Results.Count(r => r.IsSelected);
    public bool HasPendingMalicious => Results.Any(r => r.Pending && r.Malicious);
    public bool NothingMatches => Results.Count > 0 && ResultsView.Count == 0;

    private bool Matches(ScanResultRow r)
    {
        bool ok = Filter switch
        {
            "threats" => r.Malicious,
            "suspects" => !r.Malicious,
            "pending" => r.Pending,
            "done" => !r.Pending,
            _ => true
        };
        if (!ok || string.IsNullOrWhiteSpace(Search))
        {
            return ok;
        }

        string s = Search.Trim();
        return r.DisplayPath.Contains(s, StringComparison.OrdinalIgnoreCase) || (r.ThreatName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               r.Family.Contains(s, StringComparison.OrdinalIgnoreCase);
    }

    private void RefreshView()
    {
        ResultsView.Refresh();

        // Un résultat que le filtre cache n'est plus coché : les boutons de la sélection ne touchent que ce qui est à l'écran.
        foreach (var r in Results.Where(r => r.IsSelected && !ResultsView.Contains(r)).ToList())
        {
            r.IsSelected = false;
        }

        OnPropertyChanged(nameof(NothingMatches));
    }

    private void RaiseResults()
    {
        foreach (string p in new[]
                 {
                     nameof(ResultCount), nameof(MaliciousCount), nameof(SuspiciousCount), nameof(PendingCount), nameof(QuarantinedCount),
                     nameof(SelectedCount), nameof(HasPendingMalicious), nameof(NothingMatches), nameof(ResultTitle), nameof(ResultText)
                 })
        {
            OnPropertyChanged(p);
        }

        CommandManager.InvalidateRequerySuggested();
    }

    // ------------------------------------------------------------------ Événements du service

    public void OnStatus(StatusSnapshot status)
    {
        _lastQuick = status.Stats.LastQuickScanUtc;
        _lastFull = status.Stats.LastFullScanUtc;
        _signatures = status.SignatureCount + status.RuleCount + status.YaraRuleCount;
        foreach (string p in new[] { nameof(HeroTitle), nameof(HeroText), nameof(FullOverdue), nameof(LastQuickText), nameof(LastFullText), nameof(SignaturesText) })
        {
            OnPropertyChanged(p);
        }

        if (status.ActiveScan is not null && (Progress is null || Progress.ScanId != status.ActiveScan.ScanId || !IsScanning))
        {
            Progress = status.ActiveScan;
        }
    }

    public void OnProgress(ScanProgress progress)
    {
        Progress = progress;
        if (progress.Results is null)
        {
            return;
        }

        Results.Clear();
        foreach (var r in progress.Results.OrderByDescending(r => r.Verdict).ThenByDescending(r => r.Score))
        {
            Results.Add(new ScanResultRow(r, RaiseResults));
        }

        RaiseResults();
        if (progress.State != ScanState.Completed || _shell.DemoMode)
        {
            return;
        }

        int malicious = progress.Results.Count(r => r.Verdict == Verdict.Malicious);
        int suspicious = progress.Results.Count(r => r.Verdict == Verdict.Suspicious);
        AlertSounds.Play(malicious > 0 ? AlertSound.Blocked : suspicious > 0 ? AlertSound.Decision : AlertSound.ScanDone);
        if (malicious + suspicious == 0)
        {
            _shell.ShowToast("Analyse terminée", $"Aucune menace détectée sur {progress.FilesScanned:N0} fichiers.", Severity.Low);
        }
        else
        {
            _shell.ShowToast("Analyse terminée", $"{malicious} menace(s) neutralisée(s), {suspicious} élément(s) suspect(s) à examiner.",
                malicious > 0 ? Severity.Critical : Severity.Medium);
        }
    }

    // ------------------------------------------------------------------ Lancer

    /// <summary>Raccourcis : dossiers où arrivent les fichiers venus d'ailleurs, et disques amovibles branchés.</summary>
    public void RefreshZones()
    {
        Zones.Clear();
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        void Add(string name, string glyph, string path, string hint)
        {
            if (!string.IsNullOrEmpty(path) && (Directory.Exists(path) || _shell.DemoMode))
            {
                Zones.Add(new ScanZone(name, glyph, path, hint));
            }
        }

        Add("Téléchargements", "", Path.Combine(profile, "Downloads"), "Là où arrivent les fichiers d'Internet");
        Add("Bureau", "", Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Fichiers et raccourcis posés sur le bureau");
        Add("Documents", "", Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Pièces jointes et macros");
        Add("Fichiers temporaires", "", Path.GetTempPath().TrimEnd('\\'), "Cachette préférée des logiciels malveillants");
        Add("Démarrage", "", Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Ce qui se lance à l'ouverture de session");
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady))
            {
                string label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Clé USB" : d.VolumeLabel;
                Zones.Add(new ScanZone($"{label} ({d.Name.TrimEnd('\\')})", "", d.RootDirectory.FullName,
                    $"Disque amovible · {BytesConverter.Format(d.TotalSize - d.TotalFreeSpace)} utilisés"));
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public async Task StartAsync(ScanKindDto kind, List<string>? paths)
    {
        _shell.Navigate("scan");
        if (_shell.DemoMode)
        {
            return;
        }

        SingleResult = null;
        Results.Clear();
        await _shell.Client.RequestAsync<string>(IpcCommands.ScanStart, new ScanStartRequest(kind, paths));
    }

    private async Task PickFolderAndScanAsync()
    {
        var dialog = new OpenFolderDialog { Title = "Choisissez le ou les dossiers à analyser", Multiselect = true };
        if (dialog.ShowDialog() == true && dialog.FolderNames.Length > 0)
        {
            await StartAsync(ScanKindDto.Custom, dialog.FolderNames.ToList());
        }
    }

    private async Task PickFileAndScanAsync()
    {
        var dialog = new OpenFileDialog { Title = "Choisissez le fichier à analyser", CheckFileExists = true };
        if (dialog.ShowDialog() == true)
        {
            await ScanPathsAsync(new[] { dialog.FileName });
        }
    }

    /// <summary>Glisser-déposer ou sélection : un fichier est analysé immédiatement, un dossier lance une analyse personnalisée.</summary>
    public async Task ScanPathsAsync(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0 || _shell.DemoMode)
        {
            return;
        }

        if (paths.Count == 1 && File.Exists(paths[0]))
        {
            SingleResult = await _shell.Client.RequestAsync<ScanResult>(IpcCommands.FileScan, new PathRequest(paths[0]), 120_000);
            return;
        }

        await StartAsync(ScanKindDto.Custom, paths.ToList());
    }

    private async Task CancelAsync()
    {
        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.ScanCancel);
        }
    }

    // ------------------------------------------------------------------ Décider

    private List<ScanResultRow> RowsOf(object? parameter) => parameter switch
    {
        ScanResultRow r => new List<ScanResultRow> { r },
        ScanResult s => Results.Where(r => r.Result == s).ToList(),
        _ => new List<ScanResultRow>()
    };

    private static string Names(IReadOnlyList<ScanResultRow> rows) =>
        string.Join(", ", rows.Take(4).Select(r => r.FileName)) + (rows.Count > 4 ? Loc.F(" et {0} autre(s)", rows.Count - 4) : "");

    private async Task QuarantineAsync(List<ScanResultRow> rows)
    {
        rows = rows.Where(r => r.Pending).ToList();
        if (rows.Count == 0)
        {
            return;
        }

        string warning = rows.Any(r => !r.Malicious)
            ? "\n\nUn fichier seulement « suspect » n'est pas forcément dangereux : s'il fait partie d'un logiciel que vous avez installé, ce logiciel risque " +
              "de ne plus fonctionner. Dans ce cas, préférez « Faire confiance »."
            : "";
        if (!await _shell.ConfirmAsync(rows.Count == 1 ? $"Isoler {rows[0].FileName} ?" : $"Isoler {rows.Count} fichiers ?",
                Loc.F(rows.Count == 1
                    ? "Il sera chiffré et retiré de son emplacement, restaurable à tout moment depuis la quarantaine.{0}\n\n{1}"
                    : "Ils seront chiffrés et retirés de leur emplacement, restaurables à tout moment depuis la quarantaine.{0}\n\n{1}",
                    Loc.T(warning), Names(rows)), "Isoler"))
        {
            return;
        }

        var failures = new List<string>();
        foreach (var r in rows)
        {
            try
            {
                if (!_shell.DemoMode)
                {
                    await _shell.Client.RequestAsync<QuarantineItem>(IpcCommands.QuarantineFile, new PathRequest(r.Path), 120_000);
                }

                r.MarkQuarantined();
            }
            catch (Exception ex)
            {
                failures.Add($"{r.FileName} : {ex.Message}");
            }
        }

        RaiseResults();
        RefreshView();
        int done = rows.Count - failures.Count;
        if (done > 0)
        {
            _shell.ShowToast(done == 1 ? "Mis en quarantaine" : $"{done} fichiers mis en quarantaine", Names(rows.Where(r => r.Quarantined).ToList()), Severity.Low);
            _ = _shell.Quarantine.RefreshAsync();
        }

        if (failures.Count > 0)
        {
            _shell.ShowToast("Isolement incomplet", string.Join("\n", failures.Take(4)), Severity.High);
        }
    }

    private async Task TrustAsync(List<ScanResultRow> rows)
    {
        rows = rows.Where(r => r.Pending).ToList();
        if (rows.Count == 0)
        {
            return;
        }

        string danger = rows.Any(r => r.Malicious)
            ? Loc.F("\n\nAttention : Rempart est sûr de lui pour {0}. Ne faites confiance que si vous savez d'où vient le fichier.", Names(rows.Where(r => r.Malicious).ToList()))
            : "";
        if (!await _shell.ConfirmAsync(rows.Count == 1 ? $"Faire confiance à {rows[0].FileName} ?" : $"Faire confiance à {rows.Count} fichiers ?",
                Loc.T("Ils ne seront plus signalés. L'exclusion porte sur leur empreinte : si le fichier change, elle ne vaut plus.") + danger + $"\n\n{Names(rows)}",
                "Faire confiance"))
        {
            return;
        }

        var failures = new List<string>();
        foreach (var r in rows)
        {
            try
            {
                if (!_shell.DemoMode)
                {
                    var request = string.IsNullOrEmpty(r.Result.Sha256)
                        ? new ExclusionAddRequest(ExclusionType.File, r.Path, "Approuvé depuis une analyse", Bind: true)
                        : new ExclusionAddRequest(ExclusionType.Hash, r.Result.Sha256, $"{r.FileName} (approuvé depuis une analyse)");
                    await _shell.Client.RequestAsync<Exclusion>(IpcCommands.ExclusionsAdd, request);
                }

                r.MarkTrusted();
            }
            catch (Exception ex)
            {
                failures.Add($"{r.FileName} : {ex.Message}");
            }
        }

        RaiseResults();
        RefreshView();
        int done = rows.Count - failures.Count;
        if (done > 0)
        {
            _shell.ShowToast(done == 1 ? "Fichier approuvé" : $"{done} fichiers approuvés", "Retrouvez-les dans « Exclusions et règles ».", Severity.Low);
        }

        if (failures.Count > 0)
        {
            _shell.ShowToast("Approbation incomplète", string.Join("\n", failures.Take(4)), Severity.High);
        }
    }

    private async Task QuarantineSingleAsync()
    {
        if (SingleResult is not { } s)
        {
            return;
        }

        var row = new ScanResultRow(s, () => { });
        await QuarantineAsync(new List<ScanResultRow> { row });
        if (row.Quarantined)
        {
            SingleResult = null;
            SingleResult = s;
        }
    }

    private async Task TrustSingleAsync()
    {
        if (SingleResult is not { } s)
        {
            return;
        }

        var row = new ScanResultRow(s, () => { });
        await TrustAsync(new List<ScanResultRow> { row });
        if (row.Trusted)
        {
            SingleResult = null;
        }
    }
}
