namespace Sherrif.Services;

/// <summary>
/// Abstraction over the OS kill mechanism. The real implementation uses libc
/// kill(2); tests substitute a fake that records the call instead of signalling.
/// </summary>
public interface IProcessKiller
{
    /// <summary>
    /// Sends SIGTERM to <paramref name="pid"/>, waits up to <paramref name="gracePeriod"/>,
    /// then escalates to SIGKILL. Returns true if the signal(s) were delivered.
    /// </summary>
    Task<bool> KillAsync(int pid, TimeSpan gracePeriod, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real killer: libc kill(2). SIGTERM first (gives the process a chance to clean up),
/// then SIGKILL after the grace period. Requires CAP_KILL (or same-uid).
/// </summary>
public sealed class LinuxProcessKiller : IProcessKiller
{
    private readonly ILogger _logger = Log.ForContext<LinuxProcessKiller>();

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

            await Task.Delay(gracePeriod, cancellationToken).ConfigureAwait(false);

            // Escalate: if it's still around, force it.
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