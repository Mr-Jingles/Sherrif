
namespace Sherrif.Interfaces
{
    /// <summary>
    /// Abstraction over the OS kill mechanism. The real implementation uses libc
    /// kill(2); tests substitute a fake that records the call instead of signalling.
    /// </summary>
    public interface IProcessKiller
    {
        /// <summary>
        /// Sends SIGTERM to <paramref name="pid"/>, then waits (polling for exit)
        /// up to <paramref name="gracePeriod"/> for it to die on its own. Escalates
        /// to SIGKILL only if the process is still alive after the grace period.
        /// Returns true if the process was signalled (and, where applicable, killed).
        /// </summary>
        Task<bool> KillAsync(int pid, TimeSpan gracePeriod, CancellationToken cancellationToken = default);
    }
}
