using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Markup;

namespace Rempart.Setup.Ui;

/// <summary>
/// Textes de l'installateur, en français et en anglais. Changer de langue met à jour toute la fenêtre aussitôt
/// (les liaisons « {ui:Tr clé} » écoutent l'indexeur).
/// </summary>
internal sealed class Loc : INotifyPropertyChanged
{
    private static readonly Dictionary<string, string> Fr = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, string> En = new(StringComparer.Ordinal);

    public static Loc Instance { get; } = new();

    public static string Language { get; private set; } = "fr";

    public static bool IsFrench => Language == "fr";

    public static CultureInfo Culture => CultureInfo.GetCultureInfo(IsFrench ? "fr-FR" : "en-US");

    public static event Action? LanguageChanged;

    public event PropertyChangedEventHandler? PropertyChanged;

    public string this[string key] => Get(key);

    public static IEnumerable<string> FrenchKeys => Fr.Keys;

    public static IEnumerable<string> EnglishKeys => En.Keys;

    public static string Get(string key) =>
        (IsFrench ? Fr : En).TryGetValue(key, out var text) ? text : Fr.TryGetValue(key, out var fr) ? fr : key;

    public static string Format(string key, params object[] args) => string.Format(Culture, Get(key), args);

    public static void SetLanguage(string language)
    {
        string value = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "fr";
        if (value == Language)
        {
            return;
        }

        Language = value;
        Instance.PropertyChanged?.Invoke(Instance, new PropertyChangedEventArgs("Item[]"));
        LanguageChanged?.Invoke();
    }

    /// <summary>Langue de Windows : français si l'interface de Windows est en français, anglais sinon.</summary>
    public static string SystemLanguage() =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fr" ? "fr" : "en";

    private static void S(string key, string fr, string en)
    {
        Fr[key] = fr;
        En[key] = en;
    }

    static Loc()
    {
        // ------------------------------------------------------------ Général
        S("app.title", "Installation de Rempart", "Rempart Setup");
        S("brand.tagline", "Antivirus souverain", "Sovereign antivirus");
        S("footer.local", "100 % local · Zéro télémétrie", "100% local · Zero telemetry");
        S("prerelease", "pré-version", "preview");
        S("btn.continue", "Continuer", "Continue");
        S("btn.back", "Retour", "Back");
        S("btn.cancel", "Annuler", "Cancel");
        S("btn.close", "Fermer", "Close");
        S("btn.finish", "Terminer", "Finish");
        S("btn.install", "Installer", "Install");
        S("btn.update", "Mettre à jour", "Update");
        S("btn.repair", "Réparer", "Repair");
        S("btn.downgrade", "Installer cette version", "Install this version");
        S("btn.uninstall", "Désinstaller", "Uninstall");
        S("btn.retry", "Réessayer", "Try again");
        S("btn.copyreport", "Copier le rapport", "Copy report");
        S("btn.openlog", "Ouvrir le journal", "Open log");
        S("btn.minimize", "Réduire", "Minimize");
        S("lang.label", "Langue", "Language");
        S("lang.note", "L'interface de Rempart est en français pour le moment.", "Rempart's interface is in French for now.");

        S("nav.welcome", "Bienvenue", "Welcome");
        S("nav.license", "Licence", "License");
        S("nav.options", "Options", "Options");
        S("nav.install", "Installation", "Installation");
        S("nav.update", "Mise à jour", "Update");
        S("nav.repair", "Réparation", "Repair");
        S("nav.done", "Terminé", "Done");
        S("nav.confirm", "Confirmation", "Confirmation");
        S("nav.uninstall", "Désinstallation", "Uninstall");

        S("os.home", " Famille", " Home");
        S("os.enterprise", " Entreprise", " Enterprise");
        S("os.education", " Éducation", " Education");
        S("shortcut.description", "Rempart - antivirus local et souverain", "Rempart - local, sovereign antivirus");
        S("entry.comments", "Antivirus local et souverain", "Local, sovereign antivirus");

        // ------------------------------------------------------------ Bienvenue
        S("welcome.eyebrow", "INSTALLATION", "SETUP");
        S("welcome.title.fresh", "Bienvenue dans Rempart", "Welcome to Rempart");
        S("welcome.sub.fresh", "Rempart protège votre PC en temps réel, entièrement sur votre machine. L'installation prend moins d'une minute.",
            "Rempart protects your PC in real time, entirely on your machine. Setup takes less than a minute.");
        S("welcome.eyebrow.update", "MISE À JOUR", "UPDATE");
        S("welcome.title.update", "Une mise à jour est prête", "An update is ready");
        S("welcome.sub.update", "Rempart va passer à la nouvelle version, sans que vous ayez rien à reconfigurer.",
            "Rempart will move to the new version, with nothing for you to set up again.");
        S("welcome.keep", "Vos réglages, votre quarantaine et votre mémoire immunitaire sont conservés.",
            "Your settings, quarantine and immune memory are kept.");
        S("welcome.from", "Installée", "Installed");
        S("welcome.to", "Nouvelle", "New");
        S("welcome.eyebrow.same", "DÉJÀ INSTALLÉ", "ALREADY INSTALLED");
        S("welcome.title.same", "Rempart {0} est déjà installé", "Rempart {0} is already installed");
        S("welcome.sub.same", "Que voulez-vous faire ?", "What would you like to do?");
        S("choice.repair.title", "Réparer", "Repair");
        S("choice.repair.text", "Réinstalle les fichiers et le service de protection, sans toucher à vos données.",
            "Reinstalls the files and the protection service, without touching your data.");
        S("choice.uninstall.title", "Désinstaller", "Uninstall");
        S("choice.uninstall.text", "Retire Rempart de ce PC. Windows Defender continue de vous protéger.",
            "Removes Rempart from this PC. Windows Defender keeps protecting you.");
        S("welcome.eyebrow.newer", "VERSION PLUS RÉCENTE", "NEWER VERSION");
        S("welcome.title.newer", "Une version plus récente est installée", "A newer version is installed");
        S("welcome.sub.newer", "Rempart {0} est déjà sur ce PC. Cet installateur contient Rempart {1}, plus ancien. Vos données seront conservées, mais revenir en arrière n'est conseillé que si la nouvelle version vous pose problème.",
            "Rempart {0} is already on this PC. This setup contains Rempart {1}, which is older. Your data will be kept, but going back is only advised if the newer version causes you trouble.");
        S("welcome.downgrade.confirm", "Je veux revenir à Rempart {0}", "I want to go back to Rempart {0}");
        S("welcome.eyebrow.broken", "RÉPARATION", "REPAIR");
        S("welcome.title.broken", "Une installation incomplète a été trouvée", "An incomplete installation was found");
        S("welcome.sub.broken", "Des restes de Rempart sont présents sur ce PC. L'installation va les remettre en état, sans toucher à vos données.",
            "Parts of Rempart are left on this PC. Setup will put them back in order, without touching your data.");

        S("feature1.title", "Protection en temps réel", "Real-time protection");
        S("feature1.text", "Fichiers, programmes, scripts, réseau et rançongiciels, surveillés en continu.",
            "Files, programs, scripts, network and ransomware, watched continuously.");
        S("feature2.title", "100 % local", "100% local");
        S("feature2.text", "Aucune télémétrie, aucun compte : rien ne quitte votre PC.", "No telemetry, no account: nothing leaves your PC.");
        S("feature3.title", "Avec Windows Defender", "Alongside Windows Defender");
        S("feature3.text", "Rempart s'ajoute à la protection de Windows, il ne la remplace pas.",
            "Rempart adds to Windows protection; it doesn't replace it.");

        S("checks.title", "VOTRE PC", "YOUR PC");
        S("check.windows", "{0} · version {1}", "{0} · version {1}");
        S("check.windows.bad", "Rempart exige Windows 10 (version 1607 ou plus récente) ou Windows 11, en 64 bits.",
            "Rempart requires 64-bit Windows 10 (version 1607 or later) or Windows 11.");
        S("check.disk", "{0} libres sur le disque · {1} nécessaires", "{0} free on disk · {1} required");
        S("check.disk.bad", "Pas assez de place : {1} nécessaires, {0} libres.", "Not enough space: {1} required, {0} free.");
        S("check.av.defender", "Microsoft Defender est actif : Rempart travaille avec lui.", "Microsoft Defender is active: Rempart works alongside it.");
        S("check.av.other", "{0} est actif : Rempart fonctionne à ses côtés.", "{0} is active: Rempart runs alongside it.");
        S("check.av.none", "Windows ne signale aucun antivirus actif.", "Windows reports no active antivirus.");

        // ------------------------------------------------------------ Licence
        S("license.eyebrow", "LICENCE", "LICENSE");
        S("license.title", "Un logiciel libre", "Free software");
        S("license.sub", "Rempart est publié sous licence GNU GPL version 3. En résumé :", "Rempart is released under the GNU GPL version 3. In short:");
        S("license.point1", "Vous pouvez l'utiliser librement, à la maison comme au travail.", "You may use it freely, at home or at work.");
        S("license.point2", "Son code source est public : chacun peut le lire, le vérifier et l'améliorer.",
            "Its source code is public: anyone can read, check and improve it.");
        S("license.point3", "Vous pouvez le partager et le modifier, à condition de garder la même licence.",
            "You may share and modify it, as long as you keep the same license.");
        S("license.point4", "Il est fourni tel quel, sans garantie.", "It is provided as is, without warranty.");
        S("license.full", "TEXTE COMPLET (EN ANGLAIS)", "FULL TEXT");

        // ------------------------------------------------------------ Options
        S("options.eyebrow", "OPTIONS", "OPTIONS");
        S("options.title", "Préparez votre installation", "Set up your installation");
        S("options.sub", "Vous pourrez changer ces choix plus tard en relançant l'installateur.", "You can change these choices later by running setup again.");
        S("options.location", "EMPLACEMENT", "LOCATION");
        S("options.location.text", "Dossier protégé : seuls les administrateurs peuvent y écrire. Vos données restent dans {0}.",
            "Protected folder: only administrators can write to it. Your data stays in {0}.");
        S("options.space", "{0} sur le disque", "{0} on disk");
        S("options.choices", "VOS CHOIX", "YOUR CHOICES");
        S("opt.startmenu.title", "Raccourci dans le menu Démarrer", "Start menu shortcut");
        S("opt.startmenu.text", "Pour ouvrir Rempart comme n'importe quelle application.", "To open Rempart like any other app.");
        S("opt.desktop.title", "Raccourci sur le Bureau", "Desktop shortcut");
        S("opt.desktop.text", "Une icône Rempart sur le Bureau de tous les utilisateurs.", "A Rempart icon on everyone's desktop.");
        S("opt.tray.title", "Icône près de l'horloge au démarrage de Windows", "Icon next to the clock when Windows starts");
        S("opt.tray.text", "Rempart reste à portée de main et vous prévient dès qu'il bloque une menace.",
            "Rempart stays within reach and tells you as soon as it blocks a threat.");
        S("opt.cfa.title", "Autoriser Rempart dans l'Accès contrôlé aux dossiers", "Allow Rempart in Controlled folder access");
        S("opt.cfa.text", "Protection de Windows active sur ce PC. Avec votre accord, Rempart place des fichiers leurres (Documents, Images, Bureau) qui démasquent les rançongiciels.",
            "This Windows protection is on for this PC. With your permission, Rempart places decoy files (Documents, Pictures, Desktop) that expose ransomware.");
        S("opt.cfa.already", "Déjà autorisé sur ce PC.", "Already allowed on this PC.");

        // ------------------------------------------------------------ Progression
        S("progress.title.install", "Installation de Rempart", "Installing Rempart");
        S("progress.title.update", "Mise à jour de Rempart", "Updating Rempart");
        S("progress.title.repair", "Réparation de Rempart", "Repairing Rempart");
        S("progress.title.uninstall", "Désinstallation de Rempart", "Uninstalling Rempart");
        S("progress.sub", "Vous pouvez continuer à utiliser votre PC pendant ce temps.", "You can keep using your PC in the meantime.");
        S("step.verify", "Vérification du paquet", "Checking the package");
        S("step.stop", "Arrêt de la version installée", "Stopping the installed version");
        S("step.backup", "Mise de côté de l'ancienne version", "Setting the old version aside");
        S("step.copy", "Copie des fichiers", "Copying files");
        S("step.service", "Service de protection", "Protection service");
        S("step.integrate", "Intégration à Windows", "Windows integration");
        S("step.start", "Démarrage de la protection", "Starting protection");
        S("step.finish", "Finalisation", "Finishing");
        S("step.u.stop", "Arrêt de la protection", "Stopping protection");
        S("step.u.service", "Suppression du service", "Removing the service");
        S("step.u.clean", "Nettoyage de Windows", "Cleaning up Windows");
        S("step.u.files", "Suppression des fichiers", "Removing files");
        S("step.u.data", "Suppression de vos données", "Removing your data");
        S("maint.title", "Rempart vous demande votre accord", "Rempart needs your approval");
        S("maint.text", "Rempart se protège contre les arrêts forcés. Dans sa fenêtre, cliquez sur « Arrêter la protection » (et donnez votre code si vous en avez choisi un). L'installation reprend aussitôt.",
            "Rempart protects itself against forced shutdowns. In its window, click “Arrêter la protection” (stop protection), and enter your code if you set one. Setup resumes right away.");
        S("detail.verify", "Contrôle de l'empreinte SHA-256 du paquet…", "Checking the package's SHA-256 fingerprint…");
        S("detail.stop", "En attente de l'arrêt de la protection…", "Waiting for protection to stop…");
        S("detail.backup", "L'ancienne version est gardée de côté jusqu'à ce que la nouvelle fonctionne.", "The old version is kept aside until the new one runs.");
        S("detail.copy", "{0} / {1} fichiers · {2} sur {3}", "{0} / {1} files · {2} of {3}");
        S("detail.service", "Configuration du service Windows…", "Configuring the Windows service…");
        S("detail.integrate", "Raccourcis, démarrage et Paramètres > Applications…", "Shortcuts, startup and Settings > Apps…");
        S("detail.start", "Démarrage des boucliers…", "Starting the shields…");
        S("detail.finish", "Rangement…", "Tidying up…");
        S("detail.rollback", "Un problème est survenu : retour à l'état précédent…", "Something went wrong: restoring the previous state…");
        S("detail.clean", "Raccourcis, démarrage, fichier hosts, Accès contrôlé aux dossiers…", "Shortcuts, startup, hosts file, Controlled folder access…");
        S("detail.files", "Suppression du dossier de Rempart…", "Removing the Rempart folder…");
        S("detail.data", "Suppression de la quarantaine, des réglages et des journaux…", "Removing quarantine, settings and logs…");

        // ------------------------------------------------------------ Terminé
        S("done.title.install", "Rempart est installé", "Rempart is installed");
        S("done.title.update", "Rempart est à jour", "Rempart is up to date");
        S("done.title.repair", "Rempart est réparé", "Rempart is repaired");
        S("done.sub", "Votre PC est protégé. Rempart travaille en arrière-plan, aux côtés de Windows Defender.",
            "Your PC is protected. Rempart works in the background, alongside Windows Defender.");
        S("done.version", "Version", "Version");
        S("done.protection", "Protection", "Protection");
        S("done.protection.on", "Active", "On");
        S("done.protection.off", "Arrêtée", "Stopped");
        S("done.data", "Vos données", "Your data");
        S("done.data.kept", "Conservées", "Kept");
        S("done.data.new", "Première installation", "First installation");
        S("done.open", "Ouvrir Rempart maintenant", "Open Rempart now");
        S("done.reboot", "Quelques fichiers de l'ancienne version seront effacés au prochain redémarrage.",
            "A few files from the old version will be removed at the next restart.");
        S("warn.cfa", "L'autorisation de l'Accès contrôlé aux dossiers n'a pas pu être modifiée. Relancez l'installateur pour réessayer.",
            "Controlled folder access permission could not be changed. Run setup again to retry.");

        // ------------------------------------------------------------ Erreurs
        S("error.title", "L'installation n'a pas abouti", "Setup did not complete");
        S("error.title.uninstall", "La désinstallation n'a pas abouti", "Uninstall did not complete");
        S("error.rollback.ok", "Rien n'est perdu : la version précédente a été remise en place et redémarrée.",
            "Nothing is lost: the previous version has been restored and restarted.");
        S("error.rollback.fresh", "Les fichiers déjà copiés ont été retirés : votre PC est comme avant.",
            "Files already copied have been removed: your PC is as it was.");
        S("error.rollback.bad", "La version précédente n'a pas pu être entièrement rétablie. Relancez l'installateur, ou consultez le journal.",
            "The previous version could not be fully restored. Run setup again, or check the log.");
        S("error.nochange", "Rien n'a été modifié sur votre PC.", "Nothing was changed on your PC.");
        S("error.step", "Étape : {0}", "Step: {0}");
        S("error.what", "CE QUI S'EST PASSÉ", "WHAT HAPPENED");
        S("error.log", "Journal détaillé : {0}", "Detailed log: {0}");
        S("refused.title", "Mise à jour annulée", "Update cancelled");
        S("refused.title.uninstall", "Désinstallation annulée", "Uninstall cancelled");
        S("refused.text", "Vous avez refusé d'arrêter la protection dans la fenêtre de Rempart. Rien n'a été modifié : Rempart continue de vous protéger.",
            "You declined to stop protection in Rempart's window. Nothing was changed: Rempart keeps protecting you.");
        S("err.payload", "L'installateur est abîmé : son empreinte ne correspond pas. Téléchargez-le de nouveau depuis la page GitHub de Rempart.",
            "The setup file is damaged: its fingerprint doesn't match. Download it again from Rempart's GitHub page.");
        S("err.locked.noui", "Rempart se protège, mais son interface est introuvable pour vous demander votre accord. Redémarrez Windows en mode sans échec, puis relancez l'installateur.",
            "Rempart protects itself, but its interface can't be found to ask for your approval. Restart Windows in safe mode, then run setup again.");
        S("err.stop.timeout", "Le service de Rempart ne s'est pas arrêté à temps.", "Rempart's service did not stop in time.");
        S("err.service.open", "Le service de Rempart est verrouillé et ses réglages ont changé. Redémarrez Windows, puis relancez l'installateur.",
            "Rempart's service is locked and its settings have changed. Restart Windows, then run setup again.");
        S("err.service.broken", "Rempart est abîmé et son service est resté verrouillé. Réinstallez d'abord Rempart avec l'installateur complet : vous pourrez ensuite le désinstaller.",
            "Rempart is damaged and its service is still locked. Reinstall Rempart with the full setup first: you will then be able to uninstall it.");
        S("err.service.marked", "L'ancien service est en cours de suppression : redémarrez le PC, puis relancez l'installateur.",
            "The old service is being removed: restart the PC, then run setup again.");
        S("err.start.died", "Le service de Rempart s'est arrêté juste après son démarrage.", "Rempart's service stopped right after starting.");
        S("err.start.timeout", "Le service de Rempart n'a pas démarré à temps.", "Rempart's service did not start in time.");
        S("err.inuse", "Le dossier {0} est encore utilisé par un programme. Fermez-le, puis réessayez.",
            "The folder {0} is still in use by a program. Close it, then try again.");
        S("err.access", "Accès refusé.", "Access denied.");
        S("err.single", "L'installateur de Rempart est déjà ouvert.", "Rempart Setup is already running.");
        S("err.lite", "Ce programme sert à désinstaller Rempart. Pour l'installer, téléchargez l'installateur depuis la page GitHub de Rempart.",
            "This program uninstalls Rempart. To install it, download the setup from Rempart's GitHub page.");
        S("err.blocked", "Installation impossible sur ce PC", "Rempart can't be installed on this PC");

        // ------------------------------------------------------------ Désinstallation
        S("uninstall.eyebrow", "DÉSINSTALLATION", "UNINSTALL");
        S("uninstall.title", "Désinstaller Rempart ?", "Uninstall Rempart?");
        S("uninstall.sub", "Rempart ne protégera plus ce PC. Windows Defender, lui, continue de vous protéger.",
            "Rempart will no longer protect this PC. Windows Defender keeps protecting you.");
        S("uninstall.removes", "CE QUI SERA RETIRÉ", "WHAT WILL BE REMOVED");
        S("uninstall.r1", "Le programme et son service de protection", "The program and its protection service");
        S("uninstall.r2", "Les raccourcis et le démarrage automatique", "Shortcuts and automatic startup");
        S("uninstall.r3", "Les sites bloqués par le pare-feu de Rempart (fichier hosts)", "Sites blocked by Rempart's firewall (hosts file)");
        S("uninstall.r4", "L'autorisation dans l'Accès contrôlé aux dossiers", "The Controlled folder access permission");
        S("uninstall.keep.title", "Conserver mes données", "Keep my data");
        S("uninstall.keep.text", "La quarantaine, les réglages et la mémoire immunitaire restent dans {0}. Vous les retrouverez si vous réinstallez Rempart.",
            "Quarantine, settings and immune memory stay in {0}. They'll be back if you reinstall Rempart.");
        S("uninstall.purge.warn", "Tout sera supprimé, y compris les fichiers en quarantaine.", "Everything will be deleted, including quarantined files.");
        S("uninstall.done.title", "Rempart a été désinstallé", "Rempart has been uninstalled");
        S("uninstall.done.kept", "Vos données sont conservées dans {0}.", "Your data is kept in {0}.");
        S("uninstall.done.purged", "Toutes les données de Rempart ont été supprimées.", "All Rempart data has been deleted.");
        S("uninstall.done.reboot", "Quelques fichiers seront effacés au prochain redémarrage.", "A few files will be removed at the next restart.");
        S("uninstall.done.thanks", "Merci d'avoir essayé Rempart. Windows Defender continue de protéger votre PC.",
            "Thank you for trying Rempart. Windows Defender keeps protecting your PC.");
        S("notinstalled.title", "Rempart n'est pas installé", "Rempart is not installed");
        S("notinstalled.text", "Il n'y a rien à désinstaller sur ce PC.", "There is nothing to uninstall on this PC.");

        // ------------------------------------------------------------ Ligne de commande
        S("help.title", "Options de l'installateur", "Setup options");
        S("help.text",
            "Rempart-Setup.exe [options]\n\n" +
            "/quiet              installation (ou mise à jour) sans fenêtre\n" +
            "/uninstall          désinstallation\n" +
            "/purge              avec /uninstall : supprime aussi les données\n" +
            "/desktop            ajoute le raccourci du Bureau\n" +
            "/nostartmenu        sans raccourci dans le menu Démarrer\n" +
            "/notray             sans icône au démarrage de Windows\n" +
            "/allowcfa           autorise Rempart dans l'Accès contrôlé aux dossiers\n" +
            "/allowdowngrade     autorise l'installation d'une version plus ancienne\n" +
            "/lang:fr | /lang:en langue de l'installateur\n" +
            "/log <fichier>      journal à cet endroit\n\n" +
            "Codes de sortie : 0 réussi, 1602 annulé ou refusé, 1603 échec, 1638 version plus récente installée.\n" +
            "Une mise à jour silencieuse demande quand même l'accord de l'utilisateur dans la fenêtre de Rempart (forteresse).",
            "Rempart-Setup.exe [options]\n\n" +
            "/quiet              install (or update) without a window\n" +
            "/uninstall          uninstall\n" +
            "/purge              with /uninstall: also delete data\n" +
            "/desktop            add the desktop shortcut\n" +
            "/nostartmenu        no Start menu shortcut\n" +
            "/notray             no icon when Windows starts\n" +
            "/allowcfa           allow Rempart in Controlled folder access\n" +
            "/allowdowngrade     allow installing an older version\n" +
            "/lang:fr | /lang:en setup language\n" +
            "/log <file>         write the log there\n\n" +
            "Exit codes: 0 success, 1602 cancelled or declined, 1603 failure, 1638 newer version installed.\n" +
            "A silent update still needs the user's approval in Rempart's window (self-protection).");
    }
}

/// <summary>« {ui:Tr clé} » dans le XAML : texte traduit, mis à jour au changement de langue.</summary>
[MarkupExtensionReturnType(typeof(object))]
public sealed class TrExtension : MarkupExtension
{
    public TrExtension()
    {
    }

    public TrExtension(string key)
    {
        Key = key;
    }

    [ConstructorArgument("key")]
    public string Key { get; set; } = "";

    public override object ProvideValue(IServiceProvider serviceProvider) =>
        new Binding("[" + Key + "]") { Source = Loc.Instance, Mode = BindingMode.OneWay }.ProvideValue(serviceProvider);
}

/// <summary>Mise en forme des tailles et des numéros de version selon la langue.</summary>
internal static class Format
{
    public static string Size(long bytes)
    {
        string[] fr = { "o", "Ko", "Mo", "Go", "To" };
        string[] en = { "B", "KB", "MB", "GB", "TB" };
        string[] units = Loc.IsFrench ? fr : en;
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        string number = unit == 0 ? value.ToString("0", Loc.Culture) : value.ToString(value >= 100 ? "0" : "0.0", Loc.Culture);
        return number + (Loc.IsFrench ? " " : " ") + units[unit];
    }

    /// <summary>Chemin qui ne se coupe pas après « C: » en fin de ligne (gluon U+2060 après chaque séparateur).</summary>
    public static string Path(string path) => path.Replace(":\\", ":\u2060\\");

    /// <summary>« 0.2.0 (pré-version) ».</summary>
    public static string Version(Engine.SemVer? version, string fallback = "") =>
        version is null ? fallback : version.IsPrerelease ? $"{version.Core} ({Loc.Get("prerelease")})" : version.Core;
}
