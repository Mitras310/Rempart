using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Media;
using Microsoft.Win32;
using Rempart.UI.Services;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Langue de l'interface (français, anglais). Le texte français sert de clé (à la manière de gettext) : une traduction
/// absente laisse simplement le français, jamais une clé technique à l'écran.
/// <list type="bullet">
/// <item>Textes écrits dans le XAML : traduits au chargement de chaque élément (aucune modification des vues).</item>
/// <item>Textes calculés en C# : <see cref="T"/> et <see cref="F"/>.</item>
/// <item>Textes du service (noms des boucliers…) : traduits à l'affichage quand ils figurent dans le dictionnaire.</item>
/// </list>
/// Le changement est immédiat : les fenêtres ouvertes sont retraduites et les vues-modèles notifient leurs textes.
/// Choix mémorisé par utilisateur (interface.json) ; à défaut, celui de l'installateur (HKLM\SOFTWARE\Rempart\Language).
/// </summary>
public static class Loc
{
    public const string PrefKey = "Language";
    private const string MachineKey = @"SOFTWARE\Rempart";

    private static readonly CultureInfo En = new("en-US");
    private static readonly ConditionalWeakTable<DependencyObject, Dictionary<DependencyProperty, Entry>> Originals = new();
    private static Dictionary<string, string>? _en;
    private static HashSet<string>? _values;
    private static bool _hooked;
    private static bool _everEnglish;

    private sealed class Entry
    {
        public string Source = "";
        public string Applied = "";
    }

    public static string Language { get; private set; } = "fr";
    public static bool IsEnglish => Language == "en";

    /// <summary>Culture des dates et des nombres affichés.</summary>
    public static CultureInfo Culture => IsEnglish ? En : Res.Fr;

    public static event Action? LanguageChanged;

    /// <summary>Captures (--snapshot) : textes français rencontrés sans traduction anglaise, pour mesurer la couverture.</summary>
    public static HashSet<string>? MissingLog { get; set; }

    /// <summary>Langue mémorisée (utilisateur, sinon installateur), appliquée avant l'ouverture de la première fenêtre.</summary>
    public static void Initialize(string? forced = null)
    {
        string? chosen = forced ?? InterfacePrefs.Get(PrefKey) ?? MachineDefault();
        Language = Normalize(chosen);
        _everEnglish |= IsEnglish;
    }

    public static void SetLanguage(string language, bool save = true)
    {
        string value = Normalize(language);
        if (save)
        {
            InterfacePrefs.Set(PrefKey, value);
        }

        if (value == Language)
        {
            return;
        }

        Language = value;
        _everEnglish |= IsEnglish;
        foreach (Window w in Application.Current.Windows)
        {
            Apply(w);
        }

        LanguageChanged?.Invoke();
    }

    private static string Normalize(string? language) =>
        string.Equals(language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "fr";

    private static string? MachineDefault()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(MachineKey);
            return key?.GetValue(PrefKey) as string;
        }
        catch
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ Traduction

    /// <summary>Traduit un texte français (inchangé en français, ou si la traduction manque).</summary>
    public static string T(string? french)
    {
        if (string.IsNullOrEmpty(french) || !IsEnglish)
        {
            return french ?? "";
        }

        if (Dictionary.TryGetValue(french, out var english))
        {
            return english;
        }

        // Titres du service « Fichier suspect : setup.exe » : le début est traduit, le nom reste tel quel.
        int colon = french.IndexOf(" : ", StringComparison.Ordinal);
        if (colon > 0 && Dictionary.TryGetValue(french[..colon] + " : {0}", out var pattern))
        {
            return string.Format(Culture, pattern, french[(colon + 3)..]);
        }

        Miss(french);
        return french;
    }

    private static void Miss(string french)
    {
        if (MissingLog is not null && !EnglishValues.Contains(french) && (french.Contains(' ') || french.Any(c => c is >= 'À' and <= 'ÿ')) && french.Any(char.IsLetter))
        {
            MissingLog.Add(french);
        }
    }

    /// <summary>Texte à trous : <c>Loc.F("{0} menaces bloquées", n)</c>. Le modèle français est la clé.</summary>
    public static string F(string frenchFormat, params object?[] args) => string.Format(Culture, T(frenchFormat), args);

    /// <summary>Accord en nombre : <c>Loc.Plural(n, "{0} menace", "{0} menaces")</c> (1 et 0 au singulier en français).</summary>
    public static string Plural(long count, string one, string many)
    {
        bool single = IsEnglish ? count == 1 : count <= 1;
        return F(single ? one : many, count);
    }

    public static bool Has(string french) => Dictionary.ContainsKey(french);

    private static Dictionary<string, string> Dictionary => _en ??= LoadEnglish();

    private static HashSet<string> EnglishValues => _values ??= new HashSet<string>(Dictionary.Values);

    private static Dictionary<string, string> LoadEnglish()
    {
        try
        {
            using var stream = typeof(Loc).Assembly.GetManifestResourceStream("Rempart.UI.Lang.en.json");
            if (stream is not null)
            {
                return JsonSerializer.Deserialize<Dictionary<string, string>>(stream, new JsonSerializerOptions { ReadCommentHandling = JsonCommentHandling.Skip })
                       ?? new Dictionary<string, string>();
            }
        }
        catch
        {
            // dictionnaire illisible : l'interface reste en français
        }

        return new Dictionary<string, string>();
    }

    // ------------------------------------------------------------------ Textes du XAML

    /// <summary>
    /// Traduit chaque élément à sa première mise en page (pages, modèles de listes, menus, fenêtres). WPF ne diffuse
    /// « Loaded » qu'aux éléments qui ont leur propre gestionnaire ; « SizeChanged », lui, est levé pour tout élément
    /// affiché, y compris ceux créés plus tard (cartes dépliées, listes déroulantes).
    /// </summary>
    public static void Hook()
    {
        if (_hooked)
        {
            return;
        }

        _hooked = true;
        EventManager.RegisterClassHandler(typeof(FrameworkElement), FrameworkElement.SizeChangedEvent, new SizeChangedEventHandler((s, e) =>
        {
            // Tant que l'anglais n'a jamais servi, rien à faire : le XAML est déjà en français.
            if (s is DependencyObject d && _everEnglish)
            {
                ApplyElement(d);
            }
        }), handledEventsToo: true);
    }

    /// <summary>Retraduit tout un arbre visuel (changement de langue à chaud).</summary>
    public static void Apply(DependencyObject root)
    {
        ApplyElement(root);
        int count = root is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetChildrenCount(root) : 0;
        for (int i = 0; i < count; i++)
        {
            Apply(VisualTreeHelper.GetChild(root, i));
        }
    }

    private static void ApplyElement(DependencyObject d)
    {
        switch (d)
        {
            case TextBlock tb:
                ApplyTextBlock(tb);
                break;
            case HeaderedContentControl hc:
                Translate(hc, HeaderedContentControl.HeaderProperty);
                Translate(hc, ContentControl.ContentProperty);
                break;
            case HeaderedItemsControl hi:
                Translate(hi, HeaderedItemsControl.HeaderProperty);
                break;
            case ContentControl cc and not Window:
                Translate(cc, ContentControl.ContentProperty);
                break;
            case TextBox box:
                Translate(box, FrameworkElement.TagProperty); // texte d'invite des champs
                break;
            case Window w:
                Translate(w, Window.TitleProperty);
                break;
        }

        if (d is FrameworkElement fe)
        {
            Translate(fe, FrameworkElement.ToolTipProperty);
        }
    }

    /// <summary>
    /// Un texte d'un seul morceau est traduit en entier ; un texte composé (« Journal ( » + nombre lié + « ) ») est
    /// traduit morceau par morceau, sans jamais toucher aux morceaux liés : remplacer le texte entier détruirait les liaisons.
    /// </summary>
    private static void ApplyTextBlock(TextBlock tb)
    {
        if (IsBound(tb, TextBlock.TextProperty))
        {
            return; // texte venant du code : déjà traduit par la vue-modèle
        }

        var inlines = tb.Inlines;
        bool single = inlines.Count == 0 || (inlines.Count == 1 && inlines.FirstInline is Run only && !IsBound(only, Run.TextProperty));
        if (!single || !Translate(tb, TextBlock.TextProperty))
        {
            ApplyInlines(inlines);
        }
    }

    private static bool IsBound(DependencyObject d, DependencyProperty p) =>
        BindingOperations.IsDataBound(d, p) || DependencyPropertyHelper.GetValueSource(d, p).IsExpression;

    private static void ApplyInlines(IEnumerable inlines)
    {
        // Copie : modifier le texte d'un Run invalide l'énumération du conteneur de texte.
        foreach (var inline in inlines.Cast<object>().ToList())
        {
            switch (inline)
            {
                case Run run:
                    Translate(run, Run.TextProperty);
                    break;
                case Span span:
                    ApplyInlines(span.Inlines);
                    break;
            }
        }
    }

    /// <summary>
    /// Traduit une propriété texte écrite en dur (valeur locale ou issue d'un modèle) ; jamais une liaison ni un style
    /// (les déclencheurs de style resteraient bloqués). Retient le français d'origine pour revenir en arrière.
    /// </summary>
    private static bool Translate(DependencyObject d, DependencyProperty p)
    {
        var source = DependencyPropertyHelper.GetValueSource(d, p);
        if (source.IsExpression || (source.BaseValueSource != BaseValueSource.Local && source.BaseValueSource != BaseValueSource.ParentTemplate))
        {
            return false;
        }

        if (d.GetValue(p) is not string current || current.Length == 0 || BindingOperations.IsDataBound(d, p))
        {
            return false;
        }

        var map = Originals.GetOrCreateValue(d);
        if (!map.TryGetValue(p, out var entry) || entry.Applied != current)
        {
            // Premier passage, ou texte remplacé par le code depuis : le texte actuel (français) devient la référence.
            entry = new Entry { Source = current, Applied = current };
            map[p] = entry;
        }

        string wanted = T(entry.Source); // le français lui-même en français, ou si la traduction manque
        if (wanted != current)
        {
            d.SetValue(p, wanted);
            entry.Applied = wanted;
        }

        return true;
    }
}
