namespace Rempart.Core.Models;

/// <summary>Famille de menace et explication pour un non-spécialiste, à partir du nom de la détection.</summary>
public static class ThreatExplainer
{
    public static (string Family, string Explanation) Explain(string? threatName)
    {
        string t = (threatName ?? "").ToLowerInvariant();
        if (t.StartsWith("rempart:ai/", StringComparison.Ordinal))
        {
            return ("Reconnu par le modèle de détection", "Le modèle de détection de Rempart, entraîné sur près de 2 millions de " +
                                                          "programmes, trouve à celui-ci l'allure d'un programme malveillant ; ses raisons " +
                                                          "sont listées ci-dessous. Il juge la forme du programme, pas une signature connue : " +
                                                          "un logiciel rare et honnête peut parfois lui ressembler.");
        }

        if (t.Contains("codeinjection") || t.Contains("injector"))
        {
            return ("Injection de code", "Un programme a fait exécuter son propre code à l'intérieur d'un autre programme, pour se cacher " +
                                         "derrière lui ou profiter de ses droits. Technique typique des chevaux de Troie.");
        }

        if (t.Contains("hiddencode"))
        {
            return ("Code caché en mémoire", "Le programme exécutait du code qui n'existe dans aucun fichier du disque : une façon " +
                                             "d'échapper aux antivirus qui n'analysent que les fichiers.");
        }

        if (t.Contains("mimikatz") || t.Contains("lsass") || t.Contains("cred"))
        {
            return ("Vol de mots de passe", "Outil qui extrait les mots de passe et identifiants de Windows pour prendre le contrôle " +
                                            "du compte ou d'autres ordinateurs.");
        }

        if (t.Contains("ransom"))
        {
            return ("Rançongiciel", "Programme qui chiffre ou détruit vos fichiers pour exiger une rançon.");
        }

        if (t.Contains("downloader") || t.Contains("cradle"))
        {
            return ("Téléchargeur", "Télécharge du code depuis Internet et l'exécute directement en mémoire, sans fichier visible.");
        }

        if (t.Contains("persistence"))
        {
            return ("Démarrage automatique", "S'inscrit pour se relancer tout seul à chaque démarrage de Windows.");
        }

        if (t.Contains("obfuscation"))
        {
            return ("Code masqué", "Code volontairement rendu illisible pour cacher ce qu'il fait.");
        }

        if (t.Contains("evasion") || t.Contains("tamper") || t.Contains("amsi"))
        {
            return ("Désactivation des protections", "Tente de désactiver ou de tromper les protections de Windows et de Rempart.");
        }

        if (t.Contains("backdoor") || t.Contains("reverseshell"))
        {
            return ("Porte dérobée", "Donne à un attaquant le contrôle de l'ordinateur à distance.");
        }

        if (t.Contains("spy") || t.Contains("stealer") || t.Contains("keylog"))
        {
            return ("Espion", "Cherche à lire vos mots de passe, cookies, frappes au clavier ou fichiers personnels.");
        }

        if (t.Contains("test/"))
        {
            return ("Fichier de test", "Fichier inoffensif servant uniquement à vérifier que l'antivirus fonctionne.");
        }

        if (t.Contains("yara/") || t.Contains("hash") || t.Contains("known"))
        {
            return ("Logiciel malveillant connu", "Correspond à la signature d'une menace déjà identifiée par la communauté de la sécurité.");
        }

        if (t.Contains("heur"))
        {
            return ("Fichier suspect", "Plusieurs caractéristiques suspectes réunies (analyse heuristique).");
        }

        return ("Comportement dangereux", "Rempart a jugé ce programme ou ce comportement dangereux pour votre PC.");
    }
}
