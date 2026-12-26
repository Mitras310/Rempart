using System.Globalization;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Modèle LightGBM (format texte de save_model) évalué en C#, sans dépendance : même parcours d'arbres que
/// LightGBM (Tree::NumericalDecision / CategoricalDecision), somme des feuilles puis sigmoïde pour « binary ».
/// <see cref="Explain"/> attribue le score aux caractéristiques le long du chemin suivi dans chaque arbre
/// (méthode de Saabas : écart entre la valeur moyenne du nœud et celle de l'enfant choisi), ce qui permet
/// d'expliquer un verdict en clair.
/// </summary>
public sealed class EmberModel
{
    private const double ZeroThreshold = 1e-35f;

    private readonly Tree[] _trees;
    private readonly double _sigmoid;

    private EmberModel(Tree[] trees, double sigmoid, int featureCount)
    {
        _trees = trees;
        _sigmoid = sigmoid;
        FeatureCount = featureCount;
    }

    /// <summary>Nombre de caractéristiques attendues (max_feature_idx + 1).</summary>
    public int FeatureCount { get; }

    public int TreeCount => _trees.Length;

    /// <summary>Modèle texte LightGBM, éventuellement compressé (.gz).</summary>
    public static EmberModel Load(string path)
    {
        if (!path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
        {
            return Parse(File.ReadAllText(path));
        }

        using var gzip = new System.IO.Compression.GZipStream(File.OpenRead(path), System.IO.Compression.CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return Parse(reader.ReadToEnd());
    }

    public static EmberModel Parse(string text)
    {
        var trees = new List<Tree>();
        double sigmoid = 1.0;
        int featureCount = 0;
        Dictionary<string, string>? current = null;
        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.StartsWith("Tree=", StringComparison.Ordinal))
            {
                if (current is not null)
                {
                    trees.Add(Tree.From(current));
                }

                current = [];
                continue;
            }

            if (line == "end of trees")
            {
                break;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq], value = line[(eq + 1)..];
            if (current is not null)
            {
                current[key] = value;
            }
            else if (key == "max_feature_idx")
            {
                featureCount = int.Parse(value, CultureInfo.InvariantCulture) + 1;
            }
            else if (key == "objective")
            {
                if (!value.StartsWith("binary", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("modèle binaire attendu : " + value);
                }

                foreach (string part in value.Split(' '))
                {
                    if (part.StartsWith("sigmoid:", StringComparison.Ordinal))
                    {
                        sigmoid = double.Parse(part[8..], CultureInfo.InvariantCulture);
                    }
                }
            }
        }

        if (current is not null)
        {
            trees.Add(Tree.From(current));
        }

        if (trees.Count == 0 || featureCount == 0)
        {
            throw new InvalidDataException("modèle LightGBM vide ou illisible");
        }

        return new EmberModel([.. trees], sigmoid, featureCount);
    }

    /// <summary>Score brut (somme des feuilles), comme predict(raw_score=True).</summary>
    public double PredictRaw(ReadOnlySpan<float> features) => PredictRaw(features, _trees.Length);

    /// <summary>Score brut des premiers arbres seulement : l'avis du modèle d'avant, quand le nouveau est l'ancien suivi d'une correction.</summary>
    public double PredictRaw(ReadOnlySpan<float> features, int trees)
    {
        CheckLength(features);
        double sum = 0;
        foreach (Tree tree in _trees.AsSpan(0, Math.Clamp(trees, 0, _trees.Length)))
        {
            sum += tree.LeafValue[tree.Leaf(features)];
        }

        return sum;
    }

    /// <summary>Les deux à la fois : le score complet, et celui des <paramref name="trees"/> premiers arbres (une seule lecture).</summary>
    public double PredictRaw(ReadOnlySpan<float> features, int trees, out double first)
    {
        first = PredictRaw(features, trees);
        double sum = first;
        foreach (Tree tree in _trees.AsSpan(Math.Clamp(trees, 0, _trees.Length)))
        {
            sum += tree.LeafValue[tree.Leaf(features)];
        }

        return sum;
    }

    /// <summary>Probabilité « malveillant » entre 0 et 1, comme predict().</summary>
    public double Predict(ReadOnlySpan<float> features) => Sigmoid(PredictRaw(features));

    public double Sigmoid(double raw) => 1.0 / (1.0 + Math.Exp(-_sigmoid * raw));

    /// <summary>
    /// Contributions de chaque caractéristique au score brut ; <paramref name="contributions"/> doit avoir
    /// <see cref="FeatureCount"/> cases. Renvoie la valeur de départ (moyenne des racines) : départ + somme = score brut.
    /// </summary>
    public double Explain(ReadOnlySpan<float> features, Span<double> contributions) => Explain(features, contributions, _trees.Length);

    /// <summary>Contributions des premiers arbres seulement : les raisons du modèle d'avant.</summary>
    public double Explain(ReadOnlySpan<float> features, Span<double> contributions, int trees)
    {
        CheckLength(features);
        if (contributions.Length < FeatureCount)
        {
            throw new ArgumentException("tableau de contributions trop court", nameof(contributions));
        }

        contributions.Clear();
        double bias = 0;
        foreach (Tree tree in _trees.AsSpan(0, Math.Clamp(trees, 0, _trees.Length)))
        {
            if (tree.SplitFeature.Length == 0)
            {
                bias += tree.LeafValue[0];
                continue;
            }

            int node = 0;
            double value = tree.InternalValue[0];
            bias += value;
            while (true)
            {
                int next = tree.Next(node, features[tree.SplitFeature[node]]);
                double nextValue = next < 0 ? tree.LeafValue[~next] : tree.InternalValue[next];
                contributions[tree.SplitFeature[node]] += nextValue - value;
                if (next < 0)
                {
                    break;
                }

                node = next;
                value = nextValue;
            }
        }

        return bias;
    }

    private void CheckLength(ReadOnlySpan<float> features)
    {
        if (features.Length < FeatureCount)
        {
            throw new ArgumentException($"{FeatureCount} caractéristiques attendues, {features.Length} reçues", nameof(features));
        }
    }

    private sealed class Tree
    {
        public int[] SplitFeature = [];
        public double[] Threshold = [];
        public byte[] DecisionType = [];
        public int[] LeftChild = [];
        public int[] RightChild = [];
        public double[] LeafValue = [];
        public double[] InternalValue = [];
        public int[] CatBoundaries = [];
        public uint[] CatThreshold = [];

        public static Tree From(Dictionary<string, string> f)
        {
            var tree = new Tree { LeafValue = Doubles(f, "leaf_value") };
            int leaves = int.Parse(f["num_leaves"], CultureInfo.InvariantCulture);
            if (leaves <= 1)
            {
                return tree;
            }

            tree.SplitFeature = Ints(f, "split_feature");
            tree.Threshold = Doubles(f, "threshold");
            tree.DecisionType = [.. Ints(f, "decision_type").Select(v => (byte)v)];
            tree.LeftChild = Ints(f, "left_child");
            tree.RightChild = Ints(f, "right_child");
            tree.InternalValue = f.ContainsKey("internal_value") ? Doubles(f, "internal_value") : new double[leaves - 1];
            if (f.TryGetValue("num_cat", out string? numCat) && numCat != "0")
            {
                tree.CatBoundaries = Ints(f, "cat_boundaries");
                tree.CatThreshold = [.. f["cat_threshold"].Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Select(v => uint.Parse(v, CultureInfo.InvariantCulture))];
            }

            if (tree.SplitFeature.Length != leaves - 1 || tree.LeafValue.Length != leaves)
            {
                throw new InvalidDataException("arbre LightGBM incohérent");
            }

            return tree;
        }

        public int Leaf(ReadOnlySpan<float> features)
        {
            if (SplitFeature.Length == 0)
            {
                return 0;
            }

            int node = 0;
            while (true)
            {
                int next = Next(node, features[SplitFeature[node]]);
                if (next < 0)
                {
                    return ~next;
                }

                node = next;
            }
        }

        /// <summary>Enfant suivant (négatif = feuille ~n), règles de LightGBM tree.h.</summary>
        public int Next(int node, double value)
        {
            byte decision = DecisionType[node];
            if ((decision & 1) != 0)
            {
                // CategoricalDecision
                if (double.IsNaN(value))
                {
                    return RightChild[node];
                }

                int category = (int)value;
                if (category < 0)
                {
                    return RightChild[node];
                }

                int catIndex = (int)Threshold[node];
                int start = CatBoundaries[catIndex], count = CatBoundaries[catIndex + 1] - start;
                int word = category / 32;
                bool inSet = word < count && ((CatThreshold[start + word] >> (category % 32)) & 1) != 0;
                return inSet ? LeftChild[node] : RightChild[node];
            }

            // NumericalDecision
            int missingType = (decision >> 2) & 3; // 0 aucun, 1 zéro, 2 NaN
            if (double.IsNaN(value) && missingType != 2)
            {
                value = 0.0;
            }

            if ((missingType == 1 && value >= -ZeroThreshold && value <= ZeroThreshold) || (missingType == 2 && double.IsNaN(value)))
            {
                return (decision & 2) != 0 ? LeftChild[node] : RightChild[node];
            }

            return value <= Threshold[node] ? LeftChild[node] : RightChild[node];
        }

        private static int[] Ints(Dictionary<string, string> f, string key) =>
            [.. f[key].Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(v => int.Parse(v, CultureInfo.InvariantCulture))];

        private static double[] Doubles(Dictionary<string, string> f, string key) =>
            [.. f[key].Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(ParseDouble)];

        private static double ParseDouble(string v) => v switch
        {
            "inf" or "+inf" => double.PositiveInfinity,
            "-inf" => double.NegativeInfinity,
            "nan" or "-nan" => double.NaN,
            _ => double.Parse(v, NumberStyles.Float, CultureInfo.InvariantCulture),
        };
    }
}
