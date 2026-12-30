using Sherrif.Interfaces;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Polls /proc every <c>pollIntervalMs</c> and emits a <see cref="ProcessEvent"/>
/// for each newly observed PID. Tracks the process tree (pid → comm) so parent
/// names can be resolved for correlation.
///
/// Polling first (rather than eBPF/auditd) means zero native dependencies beyond
/// libc, trivially testable, and works on any kernel. An eBPF source can be added
/// later behind the same <see cref="IEventSource"/> interface without touching the engine.
/// </summary>
public sealed class ProcessMonitorService : IEventSource
{
    private const string ProcRoot = "/proc";

    private readonly ILogger _logger = Log.ForContext<ProcessMonitorService>();
    private readonly SherrifOptions _options;
    private readonly IPidTracker _tracker;
    private readonly object _gate = new();
    private readonly Dictionary<int, ProcessEvent> _known = new();
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public event Action<SherrifEvent>? EventEmitted;

    public ProcessMonitorService(SherrifOptions options, IPidTracker? tracker = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _tracker = tracker ?? new KnownPidTracker();
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _loop = Task.Run(() => PollLoopAsync(_cts.Token));
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _cts?.Cancel();
        return _loop ?? Task.CompletedTask;
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        _logger.Information("Process monitor started (poll every {0} ms).", _options.PollIntervalMs);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.PollIntervalMs));
        try
        {
            do
            {
                PollOnce();
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // normal shutdown
        }
        _logger.Information("Process monitor stopped.");
    }

    private void PollOnce()
    {
        if (!Directory.Exists(ProcRoot))
        {
            return; // non-Linux host: nothing to poll
        }

        var now = DateTime.UtcNow;
        var newEvents = new List<ProcessEvent>();

        foreach (var dir in SafeEnumerate(ProcRoot))
        {
            var name = Path.GetFileName(dir);
            if (!int.TryParse(name, out var pid))
            {
                continue;
            }

            var evt = TryReadProcess(pid, now);
            if (evt is null)
            {
                continue;
            }

            // Claim the PID through the shared tracker: if the realtime
            // (fanotify) source already saw this PID, it owns the event and
            // we stay silent for it.
            if (!_tracker.TryMarkNew(pid))
            {
                continue;
            }

            lock (_gate)
            {
                // Resolve the parent's comm: prefer the cache (parents are
                // usually already known), but fall back to reading
                // /proc/<ppid>/comm directly — the parent may have been
                // spawned before we started and never be in _known.
                // The engine matches Condition.ParentProcess against this.
                string parentName;
                if (_known.TryGetValue(evt.Ppid, out var parent) && !string.IsNullOrEmpty(parent.Name))
                {
                    parentName = parent.Name;
                }
                else
                {
                    parentName = ProcReader.ReadComm(evt.Ppid);
                }

                if (!string.IsNullOrEmpty(parentName))
                {
                    evt = evt with { ParentName = parentName };
                }

                _known[pid] = evt;
                newEvents.Add(evt);
            }
        }

        // Prune dead PIDs so the tree doesn't grow unbounded, and release
        // their claims so a reused PID can be claimed again.
        lock (_gate)
        {
            foreach (var pid in _known.Keys.Where(k => !ProcEntryExists(k)).ToList())
            {
                _known.Remove(pid);
                _tracker.Forget(pid);
            }
        }

        foreach (var evt in newEvents)
        {
            Raise(evt);
        }
    }

    private static bool ProcEntryExists(int pid)
    {
        try
        {
            return Directory.Exists(Path.Combine(ProcRoot, pid.ToString()));
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void Raise(SherrifEvent evt)
    {
        var handler = EventEmitted;
        if (handler is null)
        {
            return;
        }

        try
        {
            handler(evt);
        }
        catch (Exception ex)
        {
            // A misbehaving subscriber must never take the monitor loop down.
            _logger.Error("Event subscriber threw: {0}", ex.Message);
        }
    }

    private static IEnumerable<string> SafeEnumerate(string path)
    {
        try
        {
            return Directory.EnumerateDirectories(path);
        }
        catch (Exception)
        {
            return Array.Empty<string>();
        }
    }

    private static ProcessEvent? TryReadProcess(int pid, DateTime nowUtc)
    {
        try
        {
            var procDir = Path.Combine(ProcRoot, pid.ToString());
            var comm = File.ReadAllText(Path.Combine(procDir, "comm")).Trim();

            var ppid = 0;
            var uid = 0;
            foreach (var line in File.ReadLines(Path.Combine(procDir, "status")))
            {
                if (line.StartsWith("PPid:", StringComparison.Ordinal))
                {
                    ppid = ParseStatusValue(line) ?? 0;
                }
                else if (line.StartsWith("Uid:", StringComparison.Ordinal))
                {
                    uid = ParseStatusValue(line) ?? 0;
                }
            }

            var args = string.Empty;
            try
            {
                // cmdline is NUL-separated; kernel threads have no readable cmdline.
                args = File.ReadAllText(Path.Combine(procDir, "cmdline")).Replace('\0', ' ').Trim();
            }
            catch (Exception)
            {
                // leave empty
            }

            return new ProcessEvent(pid, ppid, string.Empty, comm,
                ReadLinkTarget(Path.Combine(procDir, "exe")),
                ReadLinkTarget(Path.Combine(procDir, "cwd")),
                uid, args, nowUtc);
        }
        catch (Exception)
        {
            return null; // process exited between enumeration and read
        }
    }

    /// <summary>Parses the first integer of a /proc/pid/status value, e.g. "Uid:\t0\t0\t0\t0" → 0.</summary>
    private static int? ParseStatusValue(string line)
    {
        var idx = line.IndexOf(':');
        if (idx < 0)
        {
            return null;
        }

        var first = line[(idx + 1)..].Trim().Split(' ', 2)[0];
        return int.TryParse(first, out var value) ? value : null;
    }

    private static string ReadLinkTarget(string linkPath)
    {
        try
        {
            return new FileInfo(linkPath).LinkTarget ?? string.Empty;
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }
}