namespace Sherrif.Services;

/// <summary>
/// Shared PID claim tracker: exactly one event source may claim a given PID.
/// The first source to call <see cref="TryMarkNew"/> wins; any later source
/// (the /proc poller or the fanotify realtime source) drops the event for that
/// PID. <see cref="Forget"/> releases the claim when <c>/proc/&lt;pid&gt;</c>
/// disappears so a reused PID can be claimed again.
///
/// This is what lets the realtime fanotify source and the /proc poller run
/// side by side without double-firing: whichever source sees a PID first owns
/// it, and the other stays silent for that PID.
/// </summary>
public interface IPidTracker
{
    /// <summary>
    /// Atomically claim <paramref name="pid"/>. Returns <c>true</c> only for
    /// the first source that sees the PID; <c>false</c> if another source
    /// already claimed it.
    /// </summary>
    bool TryMarkNew(int pid);

    /// <summary>Release the claim on <paramref name="pid"/> (it has exited).</summary>
    void Forget(int pid);
}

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
