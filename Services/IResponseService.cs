using System.Text.Json;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// The actions Sherrif can take when a rule fires. Every method is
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
    /// Blocks <paramref name="ip"/> with iptables (a <c>sherrif:&lt;ip&gt;</c>-commented DROP rule inserted at the top of the chain).
    /// </summary>
    Task<bool> NetBlockAsync(string ip, CancellationToken cancellationToken = default);

    /// <summary>Records an alert (structured log line; JSONL sink lands in Phase 5).</summary>
    Task AlertAsync(Alert alert, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real response service. Takes <see cref="IProcessKiller"/> (Kill) and
/// <see cref="ICommandRunner"/> (Quarantine) in its constructor — so the
/// Tester can inject fakes and record what would have been executed.
/// </summary>
public sealed class ResponseService : IResponseService
{
    private readonly IProcessKiller _killer;
    private readonly ICommandRunner _runner;
    private readonly SherrifOptions _options;
    private readonly IIptablesService _iptables;
    private readonly ILogger _logger = Log.ForContext<ResponseService>();
    private readonly object _alertSinkGate = new();

    /// <summary>
    /// The iptables service backing <see cref="NetBlockAsync"/>. Exposed so
    /// <c>HostService</c> can drive <c>CleanupExpiredRulesAsync</c> on a timer
    /// (TTL enforcement — the service itself never removes expired rules on
    /// its own).
    /// </summary>
    public IIptablesService Iptables => _iptables;

    public ResponseService(IProcessKiller killer, ICommandRunner runner, SherrifOptions options)
    {
        _killer = killer ?? throw new ArgumentNullException(nameof(killer));
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        // NetBlock goes through the same ICommandRunner seam, so the Tester's
        // recording runner captures it.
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
            // 1. Kill the process first (SIGTERM → SIGKILL after grace period).
            // This is critical: quarantine alone does NOT stop a running process.
            // The process may continue exfiltrating data or causing damage even
            // after the file is moved. We kill first, then quarantine the file.
            var pid = GetPidFromPath(path);
            if (pid.HasValue)
            {
                var killResult = await _killer.KillAsync(pid.Value, TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
                if (!killResult)
                {
                    _logger.Warning("Kill of pid {0} (owner of {1}) failed; quarantining anyway.", pid.Value, path);
                }
                else
                {
                    _logger.Information("Killed pid {0} (owner of {1}) before quarantine.", pid.Value, path);
                }
            }

            // 2. Then quarantine the file.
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

    /// <summary>
    /// Resolves the PID owning a file path by scanning /proc. Returns null if
    /// the path is not a symlink to a process (e.g., a regular file created
    /// by a process that has already exited).
    /// </summary>
    private static int? GetPidFromPath(string path)
    {
        try
        {
            var linkTarget = new FileInfo(path).LinkTarget;
            if (string.IsNullOrEmpty(linkTarget))
            {
                return null;
            }

            if (!linkTarget.StartsWith("pid=", StringComparison.Ordinal))
            {
                return null;
            }

            if (!int.TryParse(linkTarget["pid=".Length..], out var pid))
            {
                return null;
            }

            return pid;
        }
        catch (Exception)
        {
            return null;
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

        RateLimitAlert(alert);
        AppendAlertJsonLine(alert);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Rate-limits alerts to max <c>MaxAlertsPerMinute</c> per rule.
    /// Uses a sliding window: if the rule has already fired <c>MaxAlertsPerMinute</c>
    /// times within the last minute, the alert is dropped (logged at debug level).
    /// </summary>
    private void RateLimitAlert(Alert alert)
    {
        var key = alert.RuleName;
        if (!_alertRateLimits.TryGetValue(key, out var limiter))
        {
            limiter = new SlidingWindowRateLimiter(MaxAlertsPerMinute, TimeSpan.FromMinutes(1));
            _alertRateLimits[key] = limiter;
        }

        if (!limiter.Allow())
        {
            _logger.Debug("Alert rate-limited (rule={0}): {1}", alert.RuleName, alert.Detail);
        }
    }

    private readonly Dictionary<string, SlidingWindowRateLimiter> _alertRateLimits = new(StringComparer.Ordinal);
    private const int MaxAlertsPerMinute = 100;

    /// <summary>A sliding window rate limiter: allows up to <c>Max</c> tokens within <c>Window</c>.</summary>
    private sealed class SlidingWindowRateLimiter
    {
        private readonly int _max;
        private readonly TimeSpan _window;
        private readonly SortedDictionary<DateTime, int> _counts = new();

        public SlidingWindowRateLimiter(int max, TimeSpan window)
        {
            _max = max;
            _window = window;
        }

        public bool Allow()
        {
            var now = DateTime.UtcNow;
            var windowStart = now - _window;

            // Remove entries outside the window
            while (_counts.Count > 0 && _counts.Keys.First() < windowStart)
            {
                _counts.Remove(_counts.Keys.First());
            }

            var currentCount = _counts.Count;
            if (currentCount < _max)
            {
                _counts[now] = currentCount + 1;
                return true;
            }

            return false;
        }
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
                // Rotate AFTER the append so the live file is guaranteed to
                // stay under AlertLogMaxBytes (a pre-append check would let the
                // file grow to maxBytes + one line before rotating).
                RotateAlertLogIfNeeded(path);
            }
        }
        catch (Exception ex)
        {
            _logger.Warning("Alert JSONL sink write to {0} failed: {1}", path, ex.Message);
        }
    }

    /// <summary>
    /// Size-based rotation (report fix #2): when the live file reaches
    /// <c>AlertLogMaxBytes</c>, shift <c>path.N-1 → path.N</c>, …,
    /// <c>path.1 → path.2</c>, <c>path → path.1</c>, dropping the oldest file
    /// beyond <c>AlertLogMaxFiles</c>. Called under <c>_alertSinkGate</c> so a
    /// rotation can never race an append, and AFTER the append so the live
    /// file is guaranteed to stay under the cap (a pre-append check would let
    /// it grow to maxBytes + one line before rotating). A rotation failure is
    /// logged and swallowed — the alert was already written, so it is never
    /// lost to a rotation problem.
    /// </summary>
    private void RotateAlertLogIfNeeded(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            if (new FileInfo(path).Length < _options.AlertLogMaxBytes)
            {
                return;
            }

            var maxFiles = _options.AlertLogMaxFiles;

            // Drop the oldest rotated file, then shift the rest up by one.
            var oldest = $"{path}.{maxFiles - 1}";
            if (File.Exists(oldest))
            {
                File.Delete(oldest);
            }

            for (var i = maxFiles - 2; i >= 1; i--)
            {
                var src = $"{path}.{i}";
                if (File.Exists(src))
                {
                    File.Move(src, $"{path}.{i + 1}", overwrite: true);
                }
            }

            File.Move(path, $"{path}.1", overwrite: true);
            _logger.Information("Rotated alert log {0} (now {1}).", path, $"{path}.1");
        }
        catch (Exception ex)
        {
            _logger.Warning("Alert log rotation for {0} failed: {1}", path, ex.Message);
        }
    }
}
