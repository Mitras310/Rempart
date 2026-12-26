using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Ml;

/// <summary>Avis du cerveau sur un programme : probabilité d'être malveillant, palier atteint et raisons en clair.</summary>
public sealed record BrainVerdict(double Probability, double Raw, BrainLevel Level, IReadOnlyList<BrainReason> Reasons)
{
    /// <summary>
    /// Avis plus sévère du modèle d'avant, que la correction apprise sur les programmes récents a effacé. Il redevient l'avis du cerveau dès
    /// qu'un second indice, indépendant du modèle, le confirme : voir <see cref="DecisionCenter.Settle"/>. Null : les deux sont d'accord.
    /// </summary>
    public BrainVerdict? Dissent { get; init; }
}

public enum BrainLevel
{
    /// <summary>Sous le premier palier : aucun constat.</summary>
    Clean,

    /// <summary>Indice faible : ne compte qu'ajouté à d'autres indices.</summary>
    Notice,

    /// <summary>Suspect à lui seul (alerte).</summary>
    Suspicious,

    /// <summary>Malveillant, mais témoin unique : la quarantaine attend un autre indice indépendant.</summary>
    Malicious,

    /// <summary>Quasi certain (palier réglé avec une marge sur les programmes sains) : peut agir seul.</summary>
    Certain,
}

/// <summary>
/// Cerveau « programmes » de Rempart : modèle de détection (arbres de décision LightGBM) entraîné sur les programmes
/// Windows du jeu de données EMBER2024 (Apache 2.0 ; 2,34 millions de programmes uniques, chacun y figurant deux fois),
/// appliqué aux fichiers PE (exe, dll, sys…).
/// Il lit la structure du fichier sans l'exécuter, tourne sur le processeur (un seul cœur, ~20 ms par fichier, aucune
/// carte graphique ni connexion) et rend un avis expliqué. Les paliers (probabilités → points) viennent du réglage fait
/// sur les programmes sains (fichier JSON livré avec le modèle) ; l'avis passe ensuite par les mêmes garde-fous que les
/// autres heuristiques (Microsoft, éditeur signé, Program Files, applications du Store).
/// </summary>
public sealed class ProgramBrain
{
    public const string RuleId = "ML.PE";

    /// <summary>Avis du modèle réservé aux programmes signés (voir <see cref="LoadSigned"/>).</summary>
    public const string SignedRuleId = "ML.SIGNED";

    /// <summary>Nom donné à un programme signé que le modèle tient pour un virus.</summary>
    public const string SignedMalicious = "Rempart:AI/Signed.Malicious";

    private const string ModelResource = "Rempart.Brain.Model";
    private const string SettingsResource = "Rempart.Brain.Settings";

    private readonly EmberModel? _model;
    private readonly BrainSettings _settings;
    private readonly bool _signed;

    private ProgramBrain(EmberModel? model, BrainSettings settings, bool signed = false)
    {
        _model = model;
        _settings = settings;
        _signed = signed;
    }

    /// <summary>Cerveau absent (modèle introuvable ou désactivé à la construction).</summary>
    public static ProgramBrain Empty { get; } = new(null, new BrainSettings());

    public bool IsLoaded => _model is not null;

    /// <summary>Nom de la version du modèle (ex. « rempart-pe-1 »).</summary>
    public string Version => _settings.Version;

    /// <summary>Taille maximale analysée (les plus gros fichiers sont laissés aux autres couches).</summary>
    public long MaxBytes => _settings.MaxBytes;

    public BrainSettings Settings => _settings;

    /// <summary>Charge le modèle intégré à Rempart.Core.dll (modèle compressé + réglages).</summary>
    public static ProgramBrain LoadEmbedded() => LoadResource(ModelResource, SettingsResource, signed: false);

    /// <summary>
    /// Modèle réservé aux programmes signés : entraîné et réglé seulement sur eux (663 000 programmes signés d'EMBER2024, dont 61 000 virus).
    /// Pour le modèle général, une signature est presque toujours celle d'un programme honnête, et un virus signé y gagne ; ici, tous les
    /// programmes en ont une, elle ne fait donc plus gagner personne.
    /// </summary>
    public static ProgramBrain LoadSigned() => LoadResource("Rempart.SignedBrain.Model", "Rempart.SignedBrain.Settings", signed: true);

    private static ProgramBrain LoadResource(string modelName, string settingsName, bool signed)
    {
        var assembly = typeof(ProgramBrain).Assembly;
        using Stream? model = assembly.GetManifestResourceStream(modelName);
        using Stream? settings = assembly.GetManifestResourceStream(settingsName);
        if (model is null || settings is null)
        {
            return Empty;
        }

        using var gzip = new GZipStream(model, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return new ProgramBrain(EmberModel.Parse(reader.ReadToEnd()), ReadSettings(settings), signed);
    }

    /// <summary>Charge un modèle texte LightGBM (et, s'il existe, son fichier de réglages .json à côté) : outils du labo.</summary>
    public static ProgramBrain LoadFile(string modelPath, string? settingsPath = null, bool signed = false)
    {
        settingsPath ??= Path.ChangeExtension(modelPath, ".json");
        BrainSettings settings;
        if (File.Exists(settingsPath))
        {
            using var stream = File.OpenRead(settingsPath);
            settings = ReadSettings(stream);
        }
        else
        {
            settings = new BrainSettings();
        }

        return new ProgramBrain(EmberModel.Load(modelPath), settings, signed);
    }

    private static BrainSettings ReadSettings(Stream stream) =>
        JsonSerializer.Deserialize<BrainSettings>(stream, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new BrainSettings();

    /// <summary>
    /// Avis sur un fichier complet. <c>null</c> : cerveau absent, fichier hors limites ou non reconnu comme programme
    /// Windows par l'extracteur (le modèle n'a appris que des programmes : il ne juge rien d'autre).
    /// </summary>
    public BrainVerdict? Evaluate(ReadOnlyMemory<byte> data, bool explain = true)
    {
        if (_model is null || data.Length < 97 || data.Length > _settings.MaxBytes)
        {
            return null;
        }

        float[] vector;
        try
        {
            vector = EmberFeatures.Extract(data);
        }
        catch (Exception)
        {
            return null;
        }

        if (vector[2] == 0)
        {
            return null; // pas un PE lisible
        }

        double raw = _model.PredictRaw(vector, _settings.Before?.Trees ?? 0, out double first);
        double probability = _model.Sigmoid(raw);
        BrainLevel level = LevelOf(probability);
        BrainVerdict Opinion(double p, double score, BrainLevel reached, int trees)
        {
            if (reached == BrainLevel.Clean || !explain)
            {
                return new BrainVerdict(p, score, reached, []);
            }

            var contributions = new double[vector.Length];
            _model.Explain(vector, contributions, trees);
            return new BrainVerdict(p, score, reached, EmberExplainer.Explain(data, vector, contributions, max: 3));
        }

        // La correction apprise sur les programmes récents fait taire des doutes, jamais une quasi-certitude ; et quand les deux versions
        // trouvent le programme suspect, la plus sévère l'emporte. Sinon le désaccord est gardé, en attente d'un second indice. (Lot du
        // 26/12 : un virus noté 99 % par l'ancien modèle, 16 % par le nouveau. Garder d'office tout avis « malveillant » de l'ancien
        // aurait fait passer les programmes sains récents signalés de 31 à 46 sur 517.)
        if (_settings.Before is { Trees: > 0 } before)
        {
            double earlier = _model.Sigmoid(first);
            BrainLevel reached = before.LevelOf(earlier);
            if (reached > level && (reached == BrainLevel.Certain || level >= BrainLevel.Suspicious))
            {
                return Opinion(earlier, first, reached, before.Trees);
            }

            if (reached > level && reached >= BrainLevel.Suspicious)
            {
                return Opinion(probability, raw, level, int.MaxValue) with { Dissent = Opinion(earlier, first, reached, before.Trees) };
            }
        }

        return Opinion(probability, raw, level, int.MaxValue);
    }

    /// <summary>
    /// Ce que disait le modèle d'avant (ses arbres sont les premiers du nouveau, ses paliers sont gardés à côté) : outil du labo, pour vérifier
    /// qu'un virus manqué ne l'est pas à cause de la correction. Null : inconnu.
    /// </summary>
    public (string Version, double Probability, BrainLevel Level)? Earlier(ReadOnlyMemory<byte> data)
    {
        if (_model is null || _settings.Before is not { Trees: > 0 } before || data.Length < 97 || data.Length > _settings.MaxBytes)
        {
            return null;
        }

        try
        {
            float[] vector = EmberFeatures.Extract(data);
            double p = _model.Sigmoid(_model.PredictRaw(vector, before.Trees));
            return vector[2] == 0 ? null : (before.Version, p, before.LevelOf(p));
        }
        catch (Exception)
        {
            return null;
        }
    }

    public BrainLevel LevelOf(double probability) =>
        probability >= _settings.Certain.Probability ? BrainLevel.Certain
        : probability >= _settings.Malicious.Probability ? BrainLevel.Malicious
        : probability >= _settings.Suspicious.Probability ? BrainLevel.Suspicious
        : probability >= _settings.Notice.Probability ? BrainLevel.Notice
        : BrainLevel.Clean;

    /// <summary>Constat à ajouter à l'analyse (null sous le premier palier).</summary>
    public ThreatFinding? ToFinding(BrainVerdict verdict)
    {
        (int score, string name, string opinion) = _signed ? verdict.Level switch
        {
            BrainLevel.Certain => (_settings.Certain.Score, SignedMalicious,
                "Programme signé, mais le modèle de détection est quasi certain qu'il est malveillant"),
            BrainLevel.Malicious => (_settings.Malicious.Score, SignedMalicious,
                "Programme signé, mais le modèle de détection lui trouve l'allure d'un virus signé"),
            BrainLevel.Suspicious => (_settings.Suspicious.Score, "Rempart:AI/Signed.Suspicious",
                "Programme signé, mais le modèle de détection le juge suspect"),
            BrainLevel.Notice => (_settings.Notice.Score, "Rempart:AI/Signed.Unusual",
                "Programme signé, mais le modèle de détection le juge inhabituel"),
            _ => (0, "", ""),
        }
        : verdict.Level switch
        {
            BrainLevel.Certain => (_settings.Certain.Score, "Rempart:AI/Program.Malicious",
                "Le modèle de détection est quasi certain que ce programme est malveillant"),
            BrainLevel.Malicious => (_settings.Malicious.Score, "Rempart:AI/Program.Malicious",
                "Le modèle de détection reconnaît l'allure d'un programme malveillant"),
            BrainLevel.Suspicious => (_settings.Suspicious.Score, "Rempart:AI/Program.Suspicious",
                "Le modèle de détection juge ce programme suspect"),
            BrainLevel.Notice => (_settings.Notice.Score, "Rempart:AI/Program.Unusual",
                "Le modèle de détection juge ce programme inhabituel"),
            _ => (0, "", ""),
        };
        if (score <= 0)
        {
            return null;
        }

        // Jamais « 100 % » : le modèle peut se tromper.
        double shown = Math.Min(99.9, verdict.Probability * 100);
        string percent = shown.ToString(shown >= 99.5 ? "0.0" : "0", CultureInfo.GetCultureInfo("fr-FR"));
        // Avis puis raisons, séparés par « · » : l'interface traduit chaque morceau séparément.
        string description = string.Format(CultureInfo.GetCultureInfo("fr-FR"), "{0} (confiance {1} %)", opinion, percent);
        foreach (BrainReason reason in verdict.Reasons)
        {
            description += " · " + reason.Text.TrimEnd('.');
        }

        // Sous « quasi certain », l'avis du modèle est un témoin unique : il alerte, il ne condamne pas seul.
        return new ThreatFinding(_signed ? SignedRuleId : RuleId, name, ThreatCategory.Heuristic, score, description)
        {
            NeedsWitness = _signed || verdict.Level != BrainLevel.Certain
        };
    }

    /// <summary>Phrase ajoutée à un avis retenu faute d'un second indice (traduite à part par l'interface).</summary>
    public const string WitnessNote = "Seul indice : Rempart vous demande votre avis au lieu de le mettre en quarantaine";

    /// <summary>Phrase ajoutée quand les deux versions du modèle ne sont pas d'accord et qu'un autre indice a tranché.</summary>
    public const string SplitNote = "Avis partagé : Rempart vous demande de décider au lieu de le mettre en quarantaine";
}

/// <summary>Paliers du cerveau (réglés sur des programmes sains) et limites d'analyse.</summary>
public sealed class BrainSettings
{
    public string Version { get; set; } = "";

    public long MaxBytes { get; set; } = 100L * 1024 * 1024;

    /// <summary>Indice faible : quelques points qui ne comptent qu'avec d'autres indices.</summary>
    public BrainStep Notice { get; set; } = new() { Probability = 2, Score = 0 };

    public BrainStep Suspicious { get; set; } = new() { Probability = 2, Score = 0 };

    public BrainStep Malicious { get; set; } = new() { Probability = 2, Score = 0 };

    /// <summary>Quasi certain : seul palier où l'avis du modèle peut faire mettre un fichier en quarantaine sans autre indice.</summary>
    public BrainStep Certain { get; set; } = new() { Probability = 2, Score = 0 };

    /// <summary>Mesures du modèle (pour l'affichage et les notes de version) : texte libre.</summary>
    public Dictionary<string, string> Measures { get; set; } = new();

    /// <summary>Le modèle d'avant, contenu dans celui-ci : nombre d'arbres et paliers.</summary>
    public BrainBefore? Before { get; set; }
}

public sealed class BrainBefore
{
    public string Version { get; set; } = "";

    public int Trees { get; set; }

    public double Notice { get; set; } = 2;

    public double Suspicious { get; set; } = 2;

    public double Malicious { get; set; } = 2;

    public double Certain { get; set; } = 2;

    public BrainLevel LevelOf(double probability) =>
        probability >= Certain ? BrainLevel.Certain
        : probability >= Malicious ? BrainLevel.Malicious
        : probability >= Suspicious ? BrainLevel.Suspicious
        : probability >= Notice ? BrainLevel.Notice
        : BrainLevel.Clean;
}

public sealed class BrainStep
{
    /// <summary>Probabilité à partir de laquelle le palier s'applique (au-dessus de 1 : palier désactivé).</summary>
    public double Probability { get; set; }

    /// <summary>Points ajoutés aux heuristiques.</summary>
    public int Score { get; set; }
}
