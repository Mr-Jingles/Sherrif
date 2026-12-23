using Microsoft.Extensions.Options;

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
}

/// <summary>Settings for the iptables rules Sherrif creates and removes.</summary>
public sealed class IptablesOptions
{
    public string Executable { get; set; } = "iptables";

    /// <summary>Executable for IPv6 rules (e.g., ip6tables).</summary>
    public string Ip6Executable { get; set; } = "ip6tables";

    public string Chain { get; set; } = "INPUT";

    public string RuleTarget { get; set; } = "DROP";
}

/// <summary>
/// Copied from Jailer's IptablesService (Phase 4, plan §3.3): executes iptables
/// via <see cref="ICommandRunner"/> so the Tester can substitute a fake that
/// records invocations instead of executing them.
///
/// One deliberate adaptation: the comment prefix is <c>sherrif:</c> (Jailer's
/// is <c>jailer:</c>). The comment is how the service recognises its *own*
/// rules when listing/deleting — two tools on one host must not remove each
/// other's rules.
/// </summary>
public sealed class IptablesService : IIptablesService
{
    private static readonly string CommentPrefix = "sherrif:";
    private readonly ICommandRunner _runner;
    private readonly IptablesOptions _options;

    private readonly ILogger _logger = Log.ForContext<IptablesService>();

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

        // -I inserts at the top of the chain so the block takes effect immediately.
        var result = await _runner.RunAsync(executable, new[]
        {
            "-I", _options.Chain,
            "-s", ip,
            "-m", "comment", "--comment", BuildComment(ip),
            "-j", _options.RuleTarget,
        }, false, cancellationToken).ConfigureAwait(false);

        if (!result.Success)
        {
            _logger.Error("Failed to jail {0}: {1}", ip, result.StandardError.Trim());
            return false;
        }

        _logger.Information("Jailed {0} in chain {1} (target {2}).", ip, _options.Chain, _options.RuleTarget);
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

        // Match on source + comment so we only ever remove Sherrif's own rule.
        // If multiple identical rules exist (e.g. two rules for the same IP added in quick succession),
        // each deletion removes one matching entry. Loop while deletions succeed to ensure all duplicates are removed.
        do
        {
            loopCount++;

            var result = await _runner.RunAsync(executable, new[]
            {
                "-D", _options.Chain,
                "-s", ip,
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
                if (parts[i] != "-s")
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

    public async Task<bool> IsJailedAsync(string ip, CancellationToken cancellationToken = default)
    {
        var jailed = await GetJailedIpsAsync(cancellationToken).ConfigureAwait(false);
        return jailed.Contains(NormalizeIp(ip), StringComparer.OrdinalIgnoreCase);
    }
}
