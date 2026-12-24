using System.Text.Json.Serialization;

namespace Sherrif.Models;

/// <summary>Response the Sheriff takes when a rule fires.</summary>
public enum Severity
{
    Alert,
    Kill,
    Quarantine,
    NetBlock
}

/// <summary>Kind of event a condition matches against.</summary>
public enum EventType
{
    Process,
    File,
    Net
}

/// <summary>
/// A behavior rule: ALL conditions must match (AND), and at least
/// <see cref="MinMatches"/> matching events must occur within <see cref="Window"/>.
/// </summary>
public sealed class BehaviorRule
{
    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    [JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
    public Severity Severity { get; set; } = Severity.Alert;

    /// <summary>ALL conditions must match (AND).</summary>
    public List<Condition> Conditions { get; set; } = new();

    /// <summary>Correlation window for <see cref="MinMatches"/>.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Number of matching events required within <see cref="Window"/>.</summary>
    public int MinMatches { get; set; } = 1;

    /// <summary>Allowlist: events whose path matches any of these are ignored by this rule.</summary>
    public List<string> IgnorePaths { get; set; } = new();

    /// <summary>Default TTL in hours for netblock rules. Per-rule TTL can override this.</summary>
    public int DefaultTtlHours { get; set; } = 6;
}


/// <summary>
/// One selector inside a rule. Only the fields relevant to <see cref="Type"/> are used;
/// unset fields match anything. String fields are regexes (anchored matching).
/// </summary>
public sealed class Condition
{
    [JsonConverter(typeof(JsonStringEnumConverter<EventType>))]
    public EventType Type { get; set; }

    /// <summary>Regex matched against the process name (comm).</summary>
    public string? ProcessName { get; set; }

    /// <summary>Regex matched against the process path or file path.</summary>
    public string? Path { get; set; }

    /// <summary>Regex matched against the parent process name.</summary>
    public string? ParentProcess { get; set; }

    /// <summary>Regex matched against the process uid (e.g. "1000" or "^root$").</summary>
    public string? Uid { get; set; }

    /// <summary>Minimum remote port for net events (inclusive). Use with RemotePortMax for ranges.</summary>
    public int? RemotePortMin { get; set; }

    /// <summary>Maximum remote port for net events (inclusive). Use with RemotePortMin for ranges.</summary>
    public int? RemotePortMax { get; set; }

    /// <summary>Comma-separated remote ports (legacy, deprecated in favor of RemotePortMin/RemotePortMax).</summary>
    public string? RemotePort { get; set; }

    /// <summary>Regex/CIDR matched against the remote address.</summary>
    public string? RemoteIp { get; set; }

    /// <summary>Regex matched against the process arguments (argv[0] or full argv).</summary>
    public string? Args { get; set; }
}

/// <summary>
/// Sherrif configuration. Deserialized with the source-generated
/// <see cref="SherrifJsonContext"/> (trim-safe) instead of reflection-based binding.
/// </summary>
public sealed class SherrifOptions
{
    /// <summary>Poll interval for /proc-based sources, in milliseconds.</summary>
    public int PollIntervalMs { get; set; } = 250;

    /// <summary>Paths watched by the file monitor (inotify).</summary>
    public List<string> WatchPaths { get; set; } = new();

    /// <summary>Where quarantined files are moved.</summary>
    public string QuarantineDir { get; set; } = "/var/lib/sherrif/quarantine";

    /// <summary>
    /// Where alerts are appended as JSON lines (one <see cref="Alert"/> per line).
    /// The parent directory is created on first write if it does not exist; a
    /// failure to write is logged but never aborts the alert (the console line
    /// is always emitted).
    /// </summary>
    public string AlertLogPath { get; set; } = "/var/log/sherrif/alerts.jsonl";

    /// <summary>
    /// Size (bytes) at which the alert log is rotated: the current file is
    /// renamed to <c>AlertLogPath.1</c>, the previous <c>.1</c> becomes
    /// <c>.2</c>, and so on, with the oldest beyond <see cref="AlertLogMaxFiles"/>
    /// deleted. Checked on every append (cheap: one stat).
    /// </summary>
    public long AlertLogMaxBytes { get; set; } = 10 * 1024 * 1024; // 10 MB

    /// <summary>
    /// Number of rotated alert-log files to keep (<c>AlertLogPath.1</c> …
    /// <c>AlertLogPath.N-1</c>) in addition to the live file.
    /// </summary>
    public int AlertLogMaxFiles { get; set; } = 5;

    /// <summary>Per-rule + per-target cooldown so one bad process cannot spam responses.</summary>
    public int CooldownSeconds { get; set; } = 60;

    /// <summary>When true, alerts are logged but no response actions are taken.</summary>
    public bool DryRun { get; set; }

    /// <summary>Default TTL in hours for netblock rules. Per-rule TTL can override this.</summary>
    public int DefaultTtlHours { get; set; } = 6;

    public List<BehaviorRule> Rules { get; set; } = new();

    /// <summary>Rejects configurations that would misbehave at runtime. Throws <see cref="InvalidOperationException"/>.</summary>
    public void Validate()
    {
        if (PollIntervalMs <= 0)
        {
            throw new InvalidOperationException("pollIntervalMs must be > 0.");
        }

        if (CooldownSeconds < 0)
        {
            throw new InvalidOperationException("cooldownSeconds must be >= 0.");
        }

        if (string.IsNullOrWhiteSpace(QuarantineDir))
        {
            throw new InvalidOperationException("quarantineDir must not be empty.");
        }

        if (string.IsNullOrWhiteSpace(AlertLogPath))
        {
            throw new InvalidOperationException("alertLogPath must not be empty.");
        }

        if (AlertLogMaxBytes <= 0)
        {
            throw new InvalidOperationException("alertLogMaxBytes must be > 0.");
        }

        if (AlertLogMaxFiles < 2)
        {
            throw new InvalidOperationException("alertLogMaxFiles must be >= 2 (live file + at least one rotated file).");
        }

        foreach (var rule in Rules)
        {
            if (string.IsNullOrWhiteSpace(rule.Name))
            {
                throw new InvalidOperationException("Every rule needs a name.");
            }

            if (rule.Conditions is { Count: 0 })
            {
                throw new InvalidOperationException($"Rule '{rule.Name}' needs at least one condition.");
            }

            if (rule.MinMatches < 1)
            {
                throw new InvalidOperationException($"Rule '{rule.Name}' minMatches must be >= 1.");
            }

            if (rule.Window <= TimeSpan.Zero)
            {
                throw new InvalidOperationException($"Rule '{rule.Name}' window must be > 0.");
            }
        }
    }
}

/// <summary>
/// Source-generated JSON serializer context. Using this (instead of reflection-based
/// configuration binding) is what makes deserialization survive .NET trimming.
/// </summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(SherrifOptions))]
[JsonSerializable(typeof(Alert))]
public partial class SherrifJsonContext : JsonSerializerContext
{
}
