using System.Text.RegularExpressions;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Pure rule matching + correlation. No I/O, no reflection — feed it events,
/// get back alerts. Sherrif's "behavior" brain.
///
/// Per-rule semantics:
///  * An event "satisfies" a condition when the condition's Type matches the
///    event kind and every set field of the condition matches the event.
///  * Satisfying events accumulate in a sliding window of <c>rule.Window</c>.
///  * The rule fires when EVERY condition has been satisfied by at least one
///    event in the window AND the window holds at least <c>rule.MinMatches</c>
///    events (multi-condition rules correlate across events, e.g. a process
///    from /tmp plus a network event in the same burst).
///  * Firing is throttled by a per-rule + per-target cooldown
///    (<c>options.CooldownSeconds</c>) so one bad process cannot spam responses.
///  * Events whose path matches any of the rule's <c>IgnorePaths</c> are
///    invisible to the rule (allowlist).
///
/// Thread safety (report fix #3): each <see cref="RuleState"/> guards its own
/// mutable state with its own lock, so concurrent events only contend on the
/// rules they actually touch — not on a single engine-wide gate. The
/// <c>_states</c> dictionary is populated once in the constructor and never
/// mutated afterwards, so iterating it in <see cref="Process"/> needs no lock.
/// Rules are processed one at a time (each lock is released before the next is
/// taken), so there is no lock-ordering / deadlock risk.
/// </summary>
public sealed class BehaviorEngine
{
    private readonly SherrifOptions _options;
    private readonly Dictionary<string, RuleState> _states = new(StringComparer.Ordinal);

    public BehaviorEngine(SherrifOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));

        foreach (var rule in options.Rules)
        {
            if (_states.ContainsKey(rule.Name))
            {
                throw new InvalidOperationException($"Duplicate rule name '{rule.Name}'.");
            }

            _states[rule.Name] = new RuleState(rule);
        }
    }

    /// <summary>Feed an event; returns the alerts fired (usually 0 or 1).</summary>
    public IReadOnlyList<Alert> Process(SherrifEvent evt, DateTime? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(evt);

        var now = nowUtc ?? DateTime.UtcNow;
        var fired = new List<Alert>();

        // No engine-wide lock: each RuleState locks itself (see class doc).
        // The dictionary is immutable after construction, so this is safe.
        foreach (var state in _states.Values)
        {
            if (state.TryProcess(evt, now, _options.CooldownSeconds, out var alert))
            {
                fired.Add(alert!);
            }
        }

        return fired;
    }
}

/// <summary>
/// A condition with its regexes compiled once at construction (case-insensitive).
/// Unset fields match anything.
/// </summary>
internal sealed class CompiledCondition
{
    private readonly EventType _type;
    private readonly Regex? _processName;
    public Regex? PathRegex => _path;
    private readonly Regex? _path;
    private readonly Regex? _parentProcess;
    private readonly Regex? _uid;
    private readonly Regex? _args;
    private readonly int? _remotePortMin;
    private readonly int? _remotePortMax;
    private readonly HashSet<int>? _remotePort;  // specific ports (e.g., C2 list)
    private readonly Regex? _remoteIp;

    public CompiledCondition(Condition condition)
    {
        ArgumentNullException.ThrowIfNull(condition);

        _type = condition.Type;
        _processName = Compile(condition.ProcessName);
        _path = Compile(condition.Path);
        _parentProcess = Compile(condition.ParentProcess);
        _uid = Compile(condition.Uid);
        _args = Compile(condition.Args);
        _remotePortMin = condition.RemotePortMin;
        _remotePortMax = condition.RemotePortMax;

        if (condition.RemotePort is { Length: > 0 } ports)
        {
            foreach (var part in ports.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!int.TryParse(part, out var port) || port is < 1 or > 65535)
                {
                    throw new InvalidOperationException(
                        $"Invalid remote port '{part}' (expected a comma-separated list of 1-65535).");
                }

                _remotePort ??= new HashSet<int>();
                _remotePort.Add(port);
            }
        }

        _remoteIp = Compile(condition.RemoteIp);
    }

    private static Regex? Compile(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return null; // unset field matches anything
        }

        return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled);
    }

    /// <summary>True when this condition is satisfied by the event.</summary>
    public bool Matches(SherrifEvent evt)
    {
        switch (evt)
        {
            case ProcessEvent p when _type == EventType.Process:
                if (_processName is not null && !_processName.IsMatch(p.Name)) return false;
                if (_path is not null && !_path.IsMatch(p.Path)) return false;
                if (_parentProcess is not null && !_parentProcess.IsMatch(p.ParentName)) return false;
                if (_uid is not null && !_uid.IsMatch(p.Uid.ToString())) return false;
                if (_args is not null && !_args.IsMatch(p.Args)) return false;
                return true;

            case FileEvent f when _type == EventType.File:
                if (_path is not null && !_path.IsMatch(f.Path)) return false;
                if (_uid is not null && !_uid.IsMatch(f.Uid?.ToString() ?? "")) return false;
                return true;

            case NetEvent n when _type == EventType.Net:
                if (_remotePortMin.HasValue && n.RemotePort < _remotePortMin.Value) return false;
                if (_remotePortMax.HasValue && n.RemotePort > _remotePortMax.Value) return false;
                if (_remotePort is not null && !_remotePort.Contains(n.RemotePort)) return false;
                if (_remoteIp is not null && !_remoteIp.IsMatch(n.RemoteAddr)) return false;
                return true;

            default:
                return false; // condition type and event kind differ
        }
    }
}

/// <summary>
/// Mutable per-rule matching state: a sliding window of satisfied events and a
/// cooldown table, both keyed per target. Thread-safe: all access to the
/// mutable fields below is guarded by this rule's own <c>_gate</c> (report
/// fix #3) — the engine no longer serializes every rule behind one lock.
///
/// The window is per-target on purpose: a multi-condition rule (e.g. "process
/// from /tmp" + "network") must correlate events from the SAME target (one pid),
/// not mix a /tmp process from pid A with a network event from pid B.
/// </summary>
internal sealed class RuleState
{
    private readonly object _gate = new();
    private readonly BehaviorRule _rule;
    private readonly List<CompiledCondition> _conditions;
    private readonly long _fullMask;
    private readonly Dictionary<string, Queue<(DateTime Ts, long SatisfiedMask)>> _windows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _cooldownUntil = new(StringComparer.Ordinal);

    /// <summary>
    /// Hard cap on the per-target window (report: "window sliding — use a
    /// circular buffer with a fixed max size"). The time-based slide already
    /// drops entries older than <c>rule.Window</c>; this cap additionally
    /// bounds memory if a single target emits a burst of events faster than
    /// they age out. When the cap is hit the oldest entry is dropped, so the
    /// window always holds the most recent <see cref="MaxWindowEntries"/>
    /// satisfying events for the target.
    /// </summary>
    private const int MaxWindowEntries = 4096;

    public RuleState(BehaviorRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);

        if (rule.Conditions.Count > 62)
        {
            throw new InvalidOperationException($"Rule '{rule.Name}' has too many conditions (max 62).");
        }

        _rule = rule;
        _conditions = rule.Conditions.Select(c => new CompiledCondition(c)).ToList();
        _fullMask = (1L << _conditions.Count) - 1;
    }

    /// <summary>
    /// Advances the rule with one event. Returns true (and sets <paramref name="alert"/>)
    /// when the rule fired and is not on cooldown for the event's target.
    /// Thread-safe: the whole body runs under this rule's <c>_gate</c>.
    /// </summary>
    public bool TryProcess(SherrifEvent evt, DateTime now, int cooldownSeconds, out Alert? alert)
    {
        lock (_gate)
        {
            alert = null;

            // Allowlist first: an ignored path is invisible to this rule.
            if (IsIgnored(evt))
            {
                return false;
            }

            var satisfied = 0L;
            for (var i = 0; i < _conditions.Count; i++)
            {
                if (_conditions[i].Matches(evt))
                {
                    satisfied |= 1L << i;
                }
            }

            if (satisfied == 0L)
            {
                return false; // event is irrelevant to this rule; do not touch the window
            }

            var target = TargetFor(evt);

            // Per-target window: only this target's events count toward the rule.
            if (!_windows.TryGetValue(target, out var window))
            {
                window = new Queue<(DateTime Ts, long SatisfiedMask)>();
                _windows[target] = window;
            }

            window.Enqueue((now, satisfied));

            // Slide the window: drop entries older than rule.Window.
            var cutoff = now - _rule.Window;
            while (window.Count > 0 && window.Peek().Ts < cutoff)
            {
                window.Dequeue();
            }

            // Cap the window at a fixed max size (report: "circular buffer with
            // a fixed max size"). The time-based slide above already drops aged
            // entries; this additionally bounds memory if a single target emits
            // a burst of events faster than they age out. Oldest entries beyond
            // the cap are dropped, so the window keeps the most recent ones.
            while (window.Count > MaxWindowEntries)
            {
                window.Dequeue();
            }

            var union = 0L;
            foreach (var entry in window)
            {
                union |= entry.SatisfiedMask;
            }

            if (union != _fullMask || window.Count < _rule.MinMatches)
            {
                return false;
            }

            if (cooldownSeconds > 0 &&
                _cooldownUntil.TryGetValue(target, out var until) &&
                now < until)
            {
                return false; // on cooldown for this target
            }

            if (cooldownSeconds > 0)
            {
                _cooldownUntil[target] = now + TimeSpan.FromSeconds(cooldownSeconds);
            }

            alert = new Alert(
                _rule.Name,
                _rule.Severity,
                _rule.Description,
                now,
                DetailFor(evt));

            // Reset this target's window so the same evidence cannot re-fire
            // immediately; the cooldown table suppresses repeats for the target.
            window.Clear();

            return true;
        }
    }

    private bool IsIgnored(SherrifEvent evt)
    {
        var path = evt switch
        {
            ProcessEvent p => p.Path,
            FileEvent f => f.Path,
            NetEvent n => n.ProcessPath ?? n.LocalAddr,
            _ => string.Empty
        };

        if (path.Length == 0)
        {
            return false;
        }

        foreach (var ignore in _rule.IgnorePaths)
        {
            if (string.IsNullOrEmpty(ignore))
            {
                continue;
            }

            // Allowlist entries are anchored prefixes ("/usr/local/bin" covers
            // everything under it) or regexes when they use regex syntax.
            if (path.StartsWith(ignore, StringComparison.Ordinal) ||
                (ignore.Contains('|') || ignore.Contains('(') || Regex.IsMatch(path, ignore)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The cooldown key for the event: the thing a response would act on.</summary>
    private static string TargetFor(SherrifEvent evt) => evt switch
    {
        ProcessEvent p => $"pid:{p.Pid}",
        NetEvent n => n.Pid is { } pid ? $"pid:{pid}" : $"net:{n.RemoteAddr}:{n.RemotePort}",
        FileEvent f => f.Pid is { } pid ? $"pid:{pid}" : $"path:{f.Path}",
        _ => "unknown"
    };

    private static string DetailFor(SherrifEvent evt) => evt switch
    {
        ProcessEvent p => $"pid={p.Pid} name={p.Name} path={p.Path} uid={p.Uid} args=[{p.Args}]",
        FileEvent f => $"path={f.Path} mask={f.Mask} pid={f.Pid?.ToString() ?? "?"} uid={f.Uid?.ToString() ?? "?"}",
        NetEvent n => $"pid={n.Pid?.ToString() ?? "?"} {n.LocalAddr} -> {n.RemoteAddr}:{n.RemotePort} ({n.State})",
        _ => evt.ToString() ?? string.Empty
    };
}