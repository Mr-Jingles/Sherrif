using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// The actions Sherrif can take when a rule fires. Phase 2 provides Kill and
/// Alert; Quarantine (Phase 3) and NetBlock (Phase 4) extend this interface.
/// Every method is dry-run aware: with <c>dryRun: true</c> the action is
/// logged instead of executed, which is what makes rollout safe.
/// </summary>
public interface IResponseService
{
    /// <summary>Kills <paramref name="pid"/> (SIGTERM, then SIGKILL after the grace period).</summary>
    Task<bool> KillAsync(int pid, CancellationToken cancellationToken = default);

    /// <summary>Records an alert (structured log line; JSONL sink lands in Phase 5).</summary>
    Task AlertAsync(Alert alert, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real response service. Takes <see cref="IProcessKiller"/> (and, once
/// Quarantine/NetBlock land, an <c>ICommandRunner</c>) in its constructor —
/// the same shape as Jailer's IptablesService — so the Tester can inject
/// fakes and record what would have been executed.
/// </summary>
public sealed class ResponseService : IResponseService
{
    private readonly IProcessKiller _killer;
    private readonly SherrifOptions _options;
    private readonly ILogger _logger = Log.ForContext<ResponseService>();

    public ResponseService(IProcessKiller killer, SherrifOptions options)
    {
        _killer = killer ?? throw new ArgumentNullException(nameof(killer));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public async Task<bool> KillAsync(int pid, CancellationToken cancellationToken = default)
    {
        if (_options.DryRun)
        {
            _logger.Information("[dry-run] Would kill pid {0}.", pid);
            return true;
        }

        try
        {
            // 2 s grace period: SIGTERM first, SIGKILL only if it survives.
            return await _killer.KillAsync(pid, TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.Error("Kill of pid {0} failed: {1}", pid, ex.Message);
            return false;
        }
    }

    public Task AlertAsync(Alert alert, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);

        _logger.Warning(
            "ALERT rule={0} severity={1} — {2} :: {3}",
            alert.RuleName,
            alert.Severity,
            string.IsNullOrEmpty(alert.Description) ? "(no description)" : alert.Description,
            alert.Detail);

        // TODO(Phase 5): append a JSON line to /var/log/sherrif/alerts.jsonl.
        return Task.CompletedTask;
    }
}
