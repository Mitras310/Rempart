using Rempart.Core.Engine.Adapting;

namespace Rempart.Service.Scanning;

/// <summary>
/// Les « voies » d'une analyse complète : combien de fichiers à la fois, et combien de Mo de gros fichiers ouverts en même temps.
/// Les consignes sont relues à chaque fichier : lancer un jeu en pleine analyse la ralentit aussitôt, le fermer la relance.
/// Chaque fichier finit par être analysé, quel que soit le rythme.
/// </summary>
internal sealed class ScanLanes
{
    private const long Heavy = 4L * 1024 * 1024;

    /// <summary>Un disque mécanique lit deux fichiers à la fois au plus : davantage, sa tête passe son temps à se déplacer.</summary>
    private const int MechanicalLanes = 2;

    private readonly Func<AdaptationPlan?> _plan;
    private readonly int _most;
    private readonly object _gate = new();
    private int _active, _mechanical;
    private long _heavyBytes;

    public ScanLanes(Func<AdaptationPlan?> plan, int most) => (_plan, _most) = (plan, most);

    public int Active => Volatile.Read(ref _active);

    /// <summary>Attend son tour. À refermer une fois le fichier analysé.</summary>
    public Pass Enter(long size, DiskKind disk, CancellationToken ct)
    {
        long heavy = size >= Heavy ? size : 0;
        bool mechanical = disk == DiskKind.Mecanique;
        lock (_gate)
        {
            while (!Open(heavy, mechanical))
            {
                ct.ThrowIfCancellationRequested();
                Monitor.Wait(_gate, 250); // les consignes peuvent changer sans qu'un fichier se termine
            }

            _active++;
            _mechanical += mechanical ? 1 : 0;
            _heavyBytes += heavy;
        }

        return new Pass(this, heavy, mechanical);
    }

    private bool Open(long heavy, bool mechanical)
    {
        var plan = _plan();
        int lanes = plan is null ? _most : Math.Min(_most, plan.ScanLanes);
        long budget = (plan?.HeavyMB ?? int.MaxValue) * 1048576L;
        return _active < lanes && (!mechanical || plan is null || _mechanical < MechanicalLanes) &&
               (heavy == 0 || _heavyBytes == 0 || _heavyBytes + heavy <= budget); // seul, un très gros fichier passe toujours
    }

    private void Leave(long heavy, bool mechanical)
    {
        lock (_gate)
        {
            _active--;
            _mechanical -= mechanical ? 1 : 0;
            _heavyBytes -= heavy;
            Monitor.PulseAll(_gate);
        }
    }

    public readonly struct Pass : IDisposable
    {
        private readonly ScanLanes _lanes;
        private readonly long _heavy;
        private readonly bool _mechanical;

        internal Pass(ScanLanes lanes, long heavy, bool mechanical) => (_lanes, _heavy, _mechanical) = (lanes, heavy, mechanical);

        public void Dispose() => _lanes.Leave(_heavy, _mechanical);
    }
}
