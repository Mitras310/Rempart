using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine.Story;
using Rempart.Core.Models;
using Rempart.Service.Native;

namespace Rempart.Service.Core;

/// <summary>
/// Un programme mis en pause l'est avec tout ce qu'il a lancé : sinon ses complices continuent l'attaque pendant que l'utilisateur lit
/// la question. Une seule question est posée, pour le programme en cause ; les autres repartent, ou s'arrêtent, avec lui.
/// Restent libres : les programmes de Windows, ceux d'un éditeur reconnu, ceux que l'utilisateur a approuvés ou qu'il lance souvent.
/// </summary>
internal sealed class FamilyPause(ProtectionEngine engine, ILogger log)
{
    private readonly ConcurrentDictionary<int, ProcessRecord> _heads = new();
    private readonly object _lock = new();

    /// <summary>Gèle la famille d'un programme qui vient d'être mis en pause. Retourne le nom des programmes gelés avec lui.</summary>
    /// <param name="head">Programme en pause, celui de la question.</param>
    /// <param name="accomplices">Autres programmes de la même attaque, d'après le fil d'attaque.</param>
    public List<string> Freeze(ProcessRecord head, IEnumerable<ProcessRecord>? accomplices = null)
    {
        lock (_lock)
        {
            // Un terminal ouvert à la main : ce qu'il a lancé avant n'est pas forcément en cause.
            bool byHand = ReconCommands.IsInteractiveShell(head.ImagePath, head.CommandLine) &&
                (engine.Processes.GetRecent(head.ParentPid) is not { } parent || engine.Processes.IsCritical(parent) || engine.Processes.IsProven(parent));
            // La liste est redemandée tant qu'elle s'allonge : un enfant né pendant la pause n'y échappe pas.
            for (int pass = 0; pass < 4; pass++)
            {
                IEnumerable<ProcessRecord> family = byHand ? [] : engine.Processes.Family(head, ask: true);
                if (pass == 0 && accomplices is not null)
                {
                    family = family.Concat(accomplices);
                }

                int added = 0;
                foreach (var p in family.Distinct().ToList())
                {
                    added += p != head && Follow(head, p) ? 1 : 0;
                }

                if (added == 0)
                {
                    break;
                }
            }

            if (head.Companions.Count > 0)
            {
                _heads[head.Pid] = head;
                log.LogInformation("{Name} (PID {Pid}) en pause avec {Count} programme(s) : {Names}", head.Name, head.Pid, head.Companions.Count,
                    string.Join(", ", head.Companions.Select(c => $"{c.Name} ({c.Pid})")));
            }

            return head.Companions.Select(c => c.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    private bool Follow(ProcessRecord head, ProcessRecord p)
    {
        // Déjà en pause pour lui-même : sa propre question est posée.
        if (p.FrozenWith is not null || p.Handled || p.EndUtc is not null || p.Suspended && !p.LaunchHold || engine.Processes.IsCritical(p) ||
            !ProcessNative.Suspend(p.Pid, p.CreatedUtc, p.ImagePath))
        {
            return false;
        }

        // Figé d'abord, vérifié ensuite : lire une signature prend un instant, dont un complice se servirait.
        if (IsInnocent(p))
        {
            ProcessNative.Resume(p.Pid);
            return false;
        }

        p.FrozenWith = head;
        head.Companions.Add(p);
        return true;
    }

    private bool IsInnocent(ProcessRecord p)
    {
        try
        {
            return engine.Processes.IsProven(p) || engine.Processes.IsUserTrusted(p, engine.Exclusions) ||
                   IsConsoleWindow(p.ImagePath, p.CommandLine ?? ProcessNative.GetCommandLine(p.Pid)) ||
                   !ProcessTracker.IsAbusable(p.ImagePath) && engine.Settings.MemoryBrain && engine.Memory.Recall(p.ImageSha256) is { IsHabitual: true };
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "Programme gelé non vérifié : {Image}", p.ImagePath);
            return false;
        }
    }

    /// <summary>
    /// Fenêtre de console ouverte par Windows lui-même pour un programme (« conhost.exe 0x4 ») : elle n'exécute rien. Avec une autre
    /// commande, le même outil peut servir à lancer un programme en cachette : il est alors traité comme les autres.
    /// </summary>
    internal static bool IsConsoleWindow(string image, string? commandLine) =>
        image.Equals(Path.Combine(Environment.SystemDirectory, "conhost.exe"), StringComparison.OrdinalIgnoreCase) && commandLine is not null &&
        System.Text.RegularExpressions.Regex.IsMatch(commandLine, @"conhost\.exe""?\s+0x[0-9a-f]+(\s+-ForceV1)?\s*$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// Un programme gelé avec un autre vient d'être jugé suspect lui-même. Vrai : sa question attend celle du premier. Faux : il n'est
    /// plus gelé, il doit être jugé comme tout le monde.
    /// </summary>
    public bool Hold(ProcessRecord p, PendingAlert question)
    {
        lock (_lock)
        {
            if (p.FrozenWith is null)
            {
                return false;
            }

            if (p.Question is null || p.Question.Score < question.Score)
            {
                p.Question = question;
            }

            return true;
        }
    }

    /// <summary>
    /// L'utilisateur laisse repartir le programme : sa famille aussi, sauf un complice jugé suspect entre-temps, dont la question est
    /// posée maintenant (il reste figé).
    /// </summary>
    /// <param name="head">Programme autorisé.</param>
    /// <param name="allowed">Menace autorisée : une même attaque n'est pas demandée deux fois.</param>
    public void Release(ProcessRecord head, string? allowed)
    {
        lock (_lock)
        {
            _heads.TryRemove(new KeyValuePair<int, ProcessRecord>(head.Pid, head));
            var companions = head.Companions.ToList();
            head.Companions.Clear();
            foreach (var c in companions)
            {
                c.FrozenWith = null;
            }

            foreach (var c in companions.Where(c => c.EndUtc is null && !c.Handled))
            {
                var question = c.Question;
                c.Question = null;
                if (question is null || allowed == Behavior.StoryKeeper.Threat && question.ThreatName == allowed)
                {
                    ProcessNative.Resume(c.Pid);
                    continue;
                }

                Ask(c, question);
                Freeze(c);
            }
        }
    }

    /// <summary>
    /// Le programme en pause s'est fermé (par son lanceur, par l'utilisateur…) ou a été arrêté : ce qui reste gelé avec lui ne doit
    /// jamais le rester sans que personne ne le sache. La question passe au plus ancien.
    /// </summary>
    public void PassOn(int pid, string? threatName, int score, string? shieldId)
    {
        if (!_heads.ContainsKey(pid))
        {
            return; // presque toujours : la fin d'un programme n'attend personne
        }

        lock (_lock)
        {
            if (!_heads.TryRemove(pid, out var head))
            {
                return;
            }

            var alive = head.Companions.Where(c => c.EndUtc is null && !c.Handled && ProcessNative.IsAlive(c.Pid)).OrderBy(c => c.StartUtc).ToList();
            head.Companions.Clear();
            if (alive.Count == 0)
            {
                return;
            }

            var heir = alive[0];
            heir.FrozenWith = null;
            foreach (var other in alive.Skip(1))
            {
                other.FrozenWith = heir;
                heir.Companions.Add(other);
            }

            if (heir.Companions.Count > 0)
            {
                _heads[heir.Pid] = heir;
            }

            var question = heir.Question ?? new PendingAlert
            {
                Kind = AlertKind.SuspendedProcess,
                Severity = Severity.High,
                Title = $"{heir.Name} a été mis en pause",
                Detail = $"{heir.Name} était en pause avec {head.Name}, qui vient de se fermer. ({threatName}, score {score}/100). " +
                         "Autorisez-le si vous lui faites confiance, sinon arrêtez-le.",
                Pid = heir.Pid,
                ProcessName = heir.Name,
                Path = heir.ImagePath,
                ThreatName = threatName,
                Score = score,
                ShieldId = shieldId
            };
            heir.Question = null;
            Ask(heir, question);
        }
    }

    /// <summary>
    /// Le service s'arrête (mise à jour de Rempart) : plus personne ne pourrait poser la question. Le programme en cause reste figé, ceux
    /// qui n'étaient gelés qu'à cause de lui repartent.
    /// </summary>
    public void ReleaseAll()
    {
        lock (_lock)
        {
            foreach (var c in _heads.Values.SelectMany(h => h.Companions).Where(c => c is { EndUtc: null, Handled: false, Question: null }))
            {
                c.FrozenWith = null;
                ProcessNative.Resume(c.Pid);
            }

            _heads.Clear();
        }
    }

    /// <summary>Programmes gelés avec celui-ci, retirés de sa famille : l'utilisateur a choisi de l'arrêter, eux avec.</summary>
    public List<ProcessRecord> Take(ProcessRecord head)
    {
        lock (_lock)
        {
            _heads.TryRemove(new KeyValuePair<int, ProcessRecord>(head.Pid, head));
            var companions = head.Companions.ToList();
            head.Companions.Clear();
            foreach (var c in companions)
            {
                c.FrozenWith = null;
                c.Question = null;
            }

            return companions.Where(c => c.EndUtc is null).ToList();
        }
    }

    /// <summary>Pose la question d'un complice déjà figé, sans jamais compter sa pause deux fois (une seule reprise la lèvera).</summary>
    private void Ask(ProcessRecord p, PendingAlert question)
    {
        lock (p.PauseLock)
        {
            if (question.ThreatName is { } threat)
            {
                p.Asked.Add(threat);
            }

            p.AskedScore = Math.Max(p.AskedScore, question.Score);

            engine.Alerts.Raise(question);
            if (p.Suspended)
            {
                ProcessNative.Resume(p.Pid); // son lancement était encore à l'étude : cette pause-là suffit
            }
            else
            {
                p.Suspended = true;
            }
        }
    }
}
