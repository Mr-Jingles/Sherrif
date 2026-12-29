using Sherrif.Interfaces;

namespace Sherrif.Services;

/// <summary>
/// Thread-safe in-memory <see cref="IPidTracker"/>. A plain locked
/// <see cref="HashSet{T}"/>: <c>TryAdd</c> is the atomic claim, <c>Remove</c>
/// is the release. No reflection, no DI — constructed manually by
/// <see cref="HostService"/> and shared with both process sources.
/// </summary>
public sealed class KnownPidTracker : IPidTracker
{
    private readonly object _gate = new();
    private readonly HashSet<int> _claimed = new();

    public bool TryMarkNew(int pid)
    {
        lock (_gate)
        {
            return _claimed.Add(pid);
        }
    }

    public void Forget(int pid)
    {
        lock (_gate)
        {
            _claimed.Remove(pid);
        }
    }
}
