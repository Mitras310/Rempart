namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Versions connues d'Inno Setup : empreintes du chargeur et du moteur d'installation, code et données compris, sans les images ni les textes
/// que chaque éditeur change. Relevées sur des installateurs du catalogue public de Microsoft (winget), et gardées seulement quand au moins
/// deux éditeurs sans lien livrent exactement les mêmes octets.
/// </summary>
internal static class InnoCodes
{
    private static readonly HashSet<string> Loaders = new(StringComparer.Ordinal)
    {
        "10153de0d5bced53ebe52641fd3040c9", // 5.5.6 (u)
        "ced75614b641e719bb22de7184b9d4f4", // 5.5.7 (u)
        "fb0027b8856ac52eb79841e1e3a39117", // 6.0.0 (u)
        "3871ad840da9ac0698216c4d63d8c184", // 6.1.0 (u)
        "1ad3763c9283dd8870cc62f7d223a8e4", // 6.1.0 (u)
        "3a920d13cab7a24bb1991e530161e32f", // 6.4.0.1
        "af94e3b832174cf86cdb4c5f7d6f4ef2", // 6.4.2
        "1f6d63f763daa5834a653663ae390230", // 6.4.3
        "b2586c94e32ab6c71da1d1fa830c5842", // 6.5.0
        "23b4ac44f9787508cbeb3036435fb906", // 6.5.2
        "a338815e00d7e1f4d62b8fc94a2927c7", // 6.7.0
        "b21aa511416c9123490fea3818534f99", // 6.7.0
        "a513505287e2af5d84cd40fe3d3d33ec", // 6.7.0
        "e1f9dbfb0f3c8e9abb5808481095de4f", // 7.0.0.3
        "78fda998667260c7ae2c842eaf7f8bec", // 7.0.0.3
        "db861ca53564d4f0b000bed8a1b67c20", // 7.1.1
        "42f36b00793bbb06235536fedd3a4113", // 7.1.1
    };

    private static readonly HashSet<string> Engines = new(StringComparer.Ordinal)
    {
        "cca20d4679604f38ea2ba0ea129dd208", // 5.5.6 (u)
        "5f2df2bf727c1ad83b3fb231e57aecaf", // 5.5.7 (u)
        "9f5dd29bccdad43b0043d099b5d03020", // 6.0.0 (u)
        "c706273bbf51f90043222bacc041ff60", // 6.1.0 (u)
        "e526349abb40422f4af60e6cd0725e96", // 6.1.0 (u)
        "b4330885bcd5c3ccd024341f5cb6720a", // 6.1.0 (u)
        "848627ef0c53aff6c1f0ac074d2811c9", // 6.4.0.1
        "e38fe3c51758f6643f54facc8fbdcb32", // 6.4.2
        "4aabea37257a8d7878893f79a0420198", // 6.4.3
        "5df52fec3a242dfc958650bbe72a27f8", // 6.5.0
        "1b47038cb4c71a7bda8c52e3d4503f3a", // 6.5.2
        "e683187bdfb0afd8df95f678c4ca3109", // 6.7.0
        "3854de9cef2f55459c1654e0c368181d", // 6.7.0
        "1cb171f6619be95c761ac21f2dee9c8f", // 6.7.0
        "720ec0c54637bb4582917a5328bacc4c", // 6.7.0
        "68ac06be7ec5d1ca223be40fe2931ce9", // 6.7.0
        "762dd6751104d0a01326c2a5525435ba", // 7.0.0.3
        "317b398aaa24f1668b9b03171c2e25ad", // 7.0.0.3
        "589bb86839f549b2e0f0a7d7ee42de7b", // 7.0.0.3
        "aa030c783c21df35f27d4053b1aaaa22", // 7.1.1
        "39909679911f6cdd4a05ea7da0ae07eb", // 7.1.1
        "851ecb75ba3e6cfd9df0185cf13a288e", // 7.1.1
    };

    public static bool KnownEngine(string engine) => Engines.Contains(engine);

    public static bool Known(string loader, string engine) => Loaders.Contains(loader) && Engines.Contains(engine);
}
