using System.Runtime;

namespace Rempart.Core.Util;

/// <summary>Rend à Windows la mémoire de travail d'un gros chargement (bases de règles), au lieu de la garder en réserve.</summary>
public static class MemoryTrim
{
    /// <summary>À n'appeler qu'après un chargement rare : le programme s'arrête une fraction de seconde.</summary>
    public static void AfterLoading()
    {
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }
}
