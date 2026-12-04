using System;
using System.Collections.Generic;

namespace Rempart.Core.Models;

/// <summary>Un mur de la forteresse : une façon précise dont Rempart se protège lui-même.</summary>
public sealed class CitadelLayer
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";

    /// <summary>« ok » (debout), « partial » (incomplet) ou « off » (absent).</summary>
    public string State { get; set; } = "off";

    public string Detail { get; set; } = "";
}

/// <summary>Tentative contre Rempart (repoussée, réparée ou signalée).</summary>
public sealed class CitadelEvent
{
    public DateTime Utc { get; set; }
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
}

/// <summary>État de la forteresse, affiché dans l'interface.</summary>
public sealed class CitadelStatus
{
    /// <summary>Faux hors du service installé (mode développement) ou en mode sans échec.</summary>
    public bool Active { get; set; }

    public string Summary { get; set; } = "";
    public List<CitadelLayer> Layers { get; set; } = new();
    public List<CitadelEvent> Events { get; set; } = new();
    public int Attempts { get; set; }
    public bool CodeSet { get; set; }
    public bool MaintenanceActive { get; set; }
    public DateTime? MaintenanceUntilUtc { get; set; }
}
