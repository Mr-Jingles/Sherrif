namespace Sherrif.Services;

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

/// <summary>
/// Real killer: libc kill(2). SIGTERM first (gives the process a chance to clean up),
/// then SIGKILL only if it is still alive after the grace period. Requires CAP_KILL
/// (or same-uid).
///
/// Wait-for-exit (report: "no kill timeout"): after SIGTERM we poll
/// <c>kill(pid, 0)</c> (a signal-0 existence check — no signal is delivered)
/// every 50 ms up to <paramref name="gracePeriod"/>. If the process exits on its
/// own we stop there and never send SIGKILL; only a process that survives the
/// whole grace period is force-killed. This replaces the old fixed-delay +
/// unconditional-SIGKILL, which wasted a SIGKILL on already-dead processes and
/// gave no upper bound on how long a kill could take.
/// </summary>
public sealed class LinuxProcessKiller : IProcessKiller
{
    private readonly ILogger _logger = Log.ForContext<LinuxProcessKiller>();

    /// <summary>Poll interval for the wait-for-exit loop.</summary>
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(50);

    public async Task<bool> KillAsync(int pid, TimeSpan gracePeriod, CancellationToken cancellationToken = default)
    {
        try
        {
            var rc = LinuxSyscalls.Kill(pid, LinuxSyscalls.SIGTERM);
            if (rc != 0)
            {
                _logger.Warning("kill({0}, SIGTERM) returned {1}.", pid, rc);
                return false;
            }
            _logger.Information("Sent SIGTERM to pid {0}.", pid);

            // Wait for the process to exit on its own, up to the grace period.
            var deadline = DateTime.UtcNow + gracePeriod;
            while (LinuxSyscalls.IsAlive(pid))
            {
                if (DateTime.UtcNow >= deadline)
                {
                    break; // survived the grace period → escalate
                }

                await Task.Delay(PollInterval, cancellationToken).ConfigureAwait(false);
            }

            if (!LinuxSyscalls.IsAlive(pid))
            {
                _logger.Information("pid {0} exited after SIGTERM (no SIGKILL needed).", pid);
                return true;
            }

            // Escalate: it's still around after the grace period, force it.
            var rc2 = LinuxSyscalls.Kill(pid, LinuxSyscalls.SIGKILL);
            if (rc2 != 0)
            {
                _logger.Warning("kill({0}, SIGKILL) returned {1}.", pid, rc2);
                return false;
            }
            _logger.Information("Sent SIGKILL to pid {0}.", pid);
            return true;
        }
        catch (DllNotFoundException)
        {
            _logger.Error("libc not available — kill is only supported on Linux. (dry-run would have logged this.)");
            return false;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
    }
}