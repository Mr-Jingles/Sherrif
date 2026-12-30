using Microsoft.Extensions.Options;
using Sherrif.Interfaces;

namespace Sherrif.Services;

/// <summary>Provides high-level operations for managing iptables rules.</summary>
public interface IIptablesService
{
    /// <summary>Inserts a blocking rule for the given IP. No-op if already blocked.</summary>
    Task<bool> JailAsync(string ip, CancellationToken cancellationToken = default);

    /// <summary>Removes the Sherrif-marked blocking rule for the given IP (if present).</summary>
    Task<bool> UnjailAsync(string ip, CancellationToken cancellationToken = default);

    /// <summary>Returns true if the given IP is currently blocked by a Sherrif-marked rule.</summary>
    Task<bool> IsJailedAsync(string ip, CancellationToken cancellationToken = default);

    /// <summary>Enumerates all IPs currently blocked by a Sherrif-marked rule.</summary>
    Task<IReadOnlyCollection<string>> GetJailedIpsAsync(CancellationToken cancellationToken = default);

    /// <summary>Removes all rules tagged with the Sherrif comment prefix.</summary>
    Task CleanupAllJailsAsync(CancellationToken cancellationToken = default);

    /// <summary>Removes all rules tagged with the Sherrif comment prefix that have exceeded their TTL.</summary>
    Task CleanupExpiredRulesAsync(CancellationToken cancellationToken = default);
}

/// <summary>Settings for the iptables rules Sherrif creates and removes.</summary>
public sealed class IptablesOptions
{
    public string Executable { get; set; } = "iptables";

    /// <summary>Executable for IPv6 rules (e.g., ip6tables).</summary>
    public string Ip6Executable { get; set; } = "ip6tables";

    public string Chain { get; set; } = "OUTPUT";

    public string RuleTarget { get; set; } = "DROP";

    /// <summary>Default TTL in hours for netblock rules. Per-rule TTL can override this.</summary>
    public int DefaultTtlHours { get; set; } = 6;

    /// <summary>Per-rule TTL in hours (0 = no TTL, rule persists until manually removed).</summary>
    public int? TtlHours { get; set; }
}

/// <summary>
/// Executes iptables via <see cref="ICommandRunner"/> so the Tester can
/// substitute a fake that records invocations instead of executing them.
///
/// The comment prefix is <c>sherrif:</c>. The comment is how the service
/// recognises its own rules when listing/deleting — two tools on one host
/// must not remove each other's rules.
///
/// Rules are tracked with a TTL (default 6 hours). <see cref="CleanupExpiredRulesAsync"/>
/// removes the expired ones; <c>HostService</c> calls it on a periodic timer
/// (every 5 minutes) so expired netblocks do not persist forever.
///
/// Thread safety: <c>JailAsync</c> (response dispatch) and
/// <c>CleanupExpiredRulesAsync</c> (the timer) may run on different threads,
/// so the TTL bookkeeping is guarded by a lock.
/// </summary>
public sealed class IptablesService : IIptablesService
{
    private static readonly string CommentPrefix = "sherrif:";
    private readonly ICommandRunner _runner;
    private readonly IptablesOptions _options;
    private readonly ILogger _logger = Log.ForContext<IptablesService>();
    private readonly object _gate = new();
    private readonly Dictionary<string, DateTime> _ruleTimestamps = new(StringComparer.Ordinal);

    public IptablesService(ICommandRunner runner)
    {
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _options = new IptablesOptions();
    }

    public IptablesService(ICommandRunner runner, IOptions<IptablesOptions> options)
    {
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _options = options.Value;
    }

    private string BuildComment(string ip) => $"{CommentPrefix}{ip}";

    /// <summary>Normalizes an IP to its canonical string form so jail/unjail always use the same spelling; unparseable input passes through.</summary>
    private static string NormalizeIp(string ip)
    {
        if (System.Net.IPAddress.TryParse(ip, out var address))
        {
            return address.ToString();
        }

        return ip;
    }

    private string GetExecutable(string ip)
    {
        if (System.Net.IPAddress.TryParse(ip, out var address))
        {
            return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? _options.Ip6Executable
                : _options.Executable;
        }
        return _options.Executable;
    }

    public async Task<bool> JailAsync(string ip, CancellationToken cancellationToken = default)
    {
        ip = NormalizeIp(ip);

        if (await IsJailedAsync(ip, cancellationToken).ConfigureAwait(false))
        {
            _logger.Debug("{0} is already jailed.", ip);
            return false;
        }

        var executable = GetExecutable(ip);
        var ttlHours = _options.TtlHours > 0 ? _options.TtlHours : _options.DefaultTtlHours;

        // -I inserts at the top of the chain so the block takes effect immediately.
        // iptables takes a global lock on the netfilter tables; a concurrent
        // iptables invocation (another tool on the host, or our own cleanup
        // timer) can make the call fail transiently. Retry a few times before
        // giving up so a single contended call does not drop the block.
        const int maxAttempts = 3;
        CommandResult result;
        for (var attempt = 1; ; attempt++)
        {
            result = await _runner.RunAsync(executable, new[]
            {
                "-I", _options.Chain,
                "-d", ip,
                "-m", "comment", "--comment", BuildComment(ip),
                "-j", _options.RuleTarget,
            }, attempt > 1, cancellationToken).ConfigureAwait(false);

            if (result.Success || attempt >= maxAttempts)
            {
                break;
            }

            _logger.Warning("Jail of {0} failed (attempt {1}/{2}): {3}", ip, attempt, maxAttempts, result.StandardError.Trim());
            await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt), cancellationToken).ConfigureAwait(false);
        }

        if (!result.Success)
        {
            _logger.Error("Failed to jail {0}: {1}", ip, result.StandardError.Trim());
            return false;
        }

        _logger.Information("Jailed {0} in chain {1} (target {2}), TTL={3}h.", ip, _options.Chain, _options.RuleTarget, ttlHours);

        // Record the timestamp for TTL-based cleanup (guarded: the cleanup
        // timer may be reading the dictionary on another thread).
        lock (_gate)
        {
            _ruleTimestamps[ip] = DateTime.UtcNow.AddHours((double)ttlHours);
        }

        return true;
    }

    public async Task<bool> UnjailAsync(string ip, CancellationToken cancellationToken = default)
    {
        ip = NormalizeIp(ip);

        if (!await IsJailedAsync(ip, cancellationToken).ConfigureAwait(false))
        {
            _logger.Debug("{0} is not currently jailed.", ip);
            return false;
        }

        var executable = GetExecutable(ip);
        int deletedCount = 0;
        int loopCount = 0;
        bool success = false;

        // Match on destination + comment so we only ever remove Sherrif's own rule.
        // If multiple identical rules exist (e.g. two rules for the same IP added in quick succession),
        // each deletion removes one matching entry. Loop while deletions succeed to ensure all duplicates are removed.
        do
        {
            loopCount++;

            var result = await _runner.RunAsync(executable, new[]
            {
                "-D", _options.Chain,
                "-d", ip,
                "-m", "comment", "--comment", BuildComment(ip),
                "-j", _options.RuleTarget,
            }, loopCount > 1, cancellationToken).ConfigureAwait(false);

            if (result.Success)
            {
                deletedCount++;
                // Continue to delete all matching rules — don't stop after one.
            }

            success = result.Success;
        } while (success && deletedCount > 0 && loopCount < 5);

        if (deletedCount == 0)
        {
            // No matching rules were found — the IP was never jailed or the rule is gone.
            _logger.Debug("No jail rule found for {0} after checking state.", ip);
            return false;
        }

        _logger.Information("Unjailed {0} ({1} rule(s) removed).", ip, deletedCount);
        return true;
    }

    public async Task<IReadOnlyCollection<string>> GetJailedIpsAsync(CancellationToken cancellationToken = default)
    {
        var ips = new List<string>();

        await AddJailedIpsFromBinary(_options.Executable, _options.Chain, ips, cancellationToken);
        await AddJailedIpsFromBinary(_options.Ip6Executable, _options.Chain, ips, cancellationToken);

        return ips.Distinct().ToList();
    }

    private async Task AddJailedIpsFromBinary(string executable, string chain, List<string> ipList, CancellationToken ct)
    {
        var result = await _runner.RunAsync(executable, new[] { "-S", chain }, false, ct).ConfigureAwait(false);

        if (!result.Success)
        {
            _logger.Warning("Failed to list chain {0} using {1}: {2}", chain, executable, result.StandardError.Trim());
            return;
        }

        foreach (var rawLine in result.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!line.Contains("--comment", StringComparison.Ordinal) || !line.Contains(CommentPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i + 1 < parts.Length; i++)
            {
                if (parts[i] != "-d")
                {
                    continue;
                }

                var candidate = parts[i + 1];
                var slash = candidate.IndexOf('/');
                if (slash > 0)
                {
                    candidate = candidate[..slash];
                }

                if (System.Net.IPAddress.TryParse(candidate, out var parsed))
                {
                    ipList.Add(parsed.ToString());
                    break;
                }
            }
        }
    }

    public async Task CleanupAllJailsAsync(CancellationToken cancellationToken = default)
    {
        _logger.Information("Cleaning up all Sherrif-marked rules...");
        var jailedIps = await GetJailedIpsAsync(cancellationToken).ConfigureAwait(false);

        foreach (var ip in jailedIps)
        {
            await UnjailAsync(ip, cancellationToken).ConfigureAwait(false);
        }

        _logger.Information("Cleanup complete. Removed {0} rules.", jailedIps.Count);
    }

    /// <summary>
    /// Removes all iptables rules tagged with the Sherrif comment prefix that have
    /// exceeded their TTL (or have no TTL set, in which case they are removed immediately).
    /// Safe to call concurrently with <see cref="JailAsync"/> (the TTL bookkeeping
    /// is lock-guarded); <c>HostService</c> invokes it on a periodic timer.
    /// </summary>
    public async Task CleanupExpiredRulesAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var expired = new List<string>();

        lock (_gate)
        {
            foreach (var kvp in _ruleTimestamps)
            {
                if (kvp.Value < now)
                {
                    expired.Add(kvp.Key);
                }
            }
        }

        if (expired.Count == 0)
        {
            //_logger.Debug("No expired iptables rules found.");
            return;
        }

        _logger.Information("Cleaning up {0} expired rule(s): {1}.", expired.Count, string.Join(", ", expired));

        foreach (var ip in expired)
        {
            var executable = GetExecutable(ip);
            var result = await _runner.RunAsync(executable, new[]
            {
                "-D", _options.Chain,
                "-d", ip,
                "-m", "comment", "--comment", BuildComment(ip),
                "-j", _options.RuleTarget,
            }, false, cancellationToken).ConfigureAwait(false);

            if (result.Success)
            {
                _logger.Information("Removed expired rule for {0}.", ip);
            }
            else
            {
                _logger.Warning("Failed to remove expired rule for {0}: {1}", ip, result.StandardError.Trim());
            }

            lock (_gate)
            {
                _ruleTimestamps.Remove(ip);
            }
        }
    }

    public async Task<bool> IsJailedAsync(string ip, CancellationToken cancellationToken = default)
    {
        var jailed = await GetJailedIpsAsync(cancellationToken).ConfigureAwait(false);
        return jailed.Contains(NormalizeIp(ip), StringComparer.OrdinalIgnoreCase);
    }
}
