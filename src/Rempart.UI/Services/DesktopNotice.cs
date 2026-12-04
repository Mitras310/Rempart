using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace Rempart.UI.Services;

public enum NoticeKind
{
    /// <summary>Menace bloquée, arrêtée ou isolée.</summary>
    Blocked,

    /// <summary>Programme mis en pause : votre décision est demandée.</summary>
    Decision,

    /// <summary>Élément suspect à vérifier.</summary>
    Suspect,

    /// <summary>Information.</summary>
    Info
}

/// <summary>
/// Notification de bureau Rempart, pensée pour être comprise d'un coup d'œil : quoi (programme), quelle menace (famille),
/// ce que Rempart a fait, et un bouton pour voir le détail.
/// </summary>
public sealed record DesktopNotice(
    NoticeKind Kind,
    string Headline,
    string Target,
    string? Family = null,
    string? ActionText = null,
    string? Detail = null,
    int Score = 0,
    string NavigateTo = "dashboard")
{
    /// <summary>Réponses possibles directement dans la notification (demande du pare-feu).</summary>
    public IReadOnlyList<NoticeChoice> Choices { get; init; } = Array.Empty<NoticeChoice>();
}

public sealed record NoticeChoice(string Text, Func<Task> Run, bool Danger = false);
