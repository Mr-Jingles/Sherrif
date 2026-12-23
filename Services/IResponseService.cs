using System.Text.Json;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// The actions Sherrif can take when a rule fires. Phase 2 provides Kill and
/// Alert; Phase 3 adds Quarantine; Phase 4 adds NetBlock. Every method is
/// dry-run aware: with <c>dryRun: true</c> the action is logged instead of
/// executed, which is what makes rollout safe.
/// </summary>
public interface IResponseService
{
    /// <summary>Kills <paramref name="pid"/> (SIGTERM, then SIGKILL after the grace period).</summary>
    Task<bool> KillAsync(int pid, CancellationToken cancellationToken = default);

    /// <summary>
    /// Quarantines <paramref name="path"/>: moves it under
    /// <c>quarantineDir/&lt;timestamp&gt;/</c> and <c>chmod 000</c>s it, preserving evidence.
    /// </summary>
    Task<bool> QuarantineAsync(string path, CancellationToken cancellationToken = default);

    /// <summary>
    /// Blocks <paramref name="ip"/> with iptables (Jailer's IptablesService pattern:
    /// a <c>sherrif:&lt;ip&gt;</c>-commented DROP rule inserted at the top of the chain).
    /// </summary>
    Task<bool> NetBlockAsync(string ip, CancellationToken cancellationToken = default);

    /// <summary>Records an alert (structured log line; JSONL sink lands in Phase 5).</summary>
    Task AlertAsync(Alert alert, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real response service. Takes <see cref="IProcessKiller"/> (Kill) and
/// <see cref="ICommandRunner"/> (Quarantine) in its constructor — the same
/// shape as Jailer's IptablesService — so the Tester can inject fakes and
/// record what would have been executed.
/// </summary>
public sealed class ResponseService : IResponseService
{
    private readonly IProcessKiller _killer;
    private readonly ICommandRunner _runner;
    private readonly SherrifOptions _options;
    private readonly IIptablesService _iptables;
    private readonly ILogger _logger = Log.ForContext<ResponseService>();
    private readonly object _alertSinkGate = new();

    public ResponseService(IProcessKiller killer, ICommandRunner runner, SherrifOptions options)
    {
        _killer = killer ?? throw new ArgumentNullException(nameof(killer));
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        // NetBlock goes through the same ICommandRunner seam (Jailer's
        // IptablesService shape), so the Tester's recording runner captures it.
        _iptables = new IptablesService(runner);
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
            var ok = await _killer.KillAsync(pid, TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                // The killer reports failure by returning false (its contract);
                // log it so a failed kill is never silent.
                _logger.Error("Kill of pid {0} failed.", pid);
            }
            return ok;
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

    public async Task<bool> QuarantineAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);

        if (_options.DryRun)
        {
            _logger.Information("[dry-run] Would quarantine {0}.", path);
            return true;
        }

        try
        {
            // Preserve evidence: move the file under quarantineDir/<timestamp>/
            // (timestamped subdir so repeated quarantines never collide), then
            // chmod 000 so it can't be executed or read back.
            var stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff");
            var destDir = Path.Combine(_options.QuarantineDir, stamp);
            var dest = Path.Combine(destDir, Path.GetFileName(path));

            Directory.CreateDirectory(destDir);

            var mv = await _runner.RunAsync("mv", new[] { path, dest }, false, cancellationToken).ConfigureAwait(false);
            if (!mv.Success)
            {
                _logger.Error("Quarantine of {0} failed (mv): {1}", path, mv.StandardError.Trim());
                return false;
            }

            var chmod = await _runner.RunAsync("chmod", new[] { "000", dest }, false, cancellationToken).ConfigureAwait(false);
            if (!chmod.Success)
            {
                _logger.Error("Quarantine of {0} moved but chmod failed: {1}", path, chmod.StandardError.Trim());
                return false;
            }

            _logger.Information("Quarantined {0} → {1}.", path, dest);
            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.Error("Quarantine of {0} failed: {1}", path, ex.Message);
            return false;
        }
    }

    public async Task<bool> NetBlockAsync(string ip, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ip);

        if (_options.DryRun)
        {
            _logger.Information("[dry-run] Would netblock {0}.", ip);
            return true;
        }

        try
        {
            // JailAsync is idempotent (it checks the chain first) and only ever
            // touches rules carrying the sherrif: comment prefix.
            var ok = await _iptables.JailAsync(ip, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                _logger.Error("NetBlock of {0} failed.", ip);
            }
            return ok;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.Error("NetBlock of {0} failed: {1}", ip, ex.Message);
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

        AppendAlertJsonLine(alert);
        return Task.CompletedTask;
    }

    // Alerts are always recorded (even in dry-run — that is the point of
    // dry-run: log everything, act on nothing). The console line above is the
    // primary record; this JSONL line is the machine-readable one. A failure
    // to write (missing directory, permissions) is logged and swallowed: an
    // alert must never be lost to a sink problem, and the sink must never
    // take the service down.
    private void AppendAlertJsonLine(Alert alert)
    {
        var path = _options.AlertLogPath;
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // Source-generated (trim-safe) serializer; Severity is written as
            // its string name (JsonStringEnumConverter on the Alert property).
            var line = JsonSerializer.Serialize(alert, SherrifJsonContext.Default.Alert);

            lock (_alertSinkGate)
            {
                File.AppendAllText(path, line + Environment.NewLine);
            }
        }
        catch (Exception ex)
        {
            _logger.Warning("Alert JSONL sink write to {0} failed: {1}", path, ex.Message);
        }
    }
}
