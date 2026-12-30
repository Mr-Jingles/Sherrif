using Sherrif.Interfaces;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Realtime process detection via fanotify <c>FAN_EVENT_ON_CHILD</c> (libc P/Invoke).
/// The kernel reports every child process the moment it is spawned — no polling.
///
/// On startup we probe: <c>fanotify_init</c>, then read <c>/proc/mounts</c>
/// and <c>fanotify_mark</c> each mount point (a <c>FAN_MARK_MOUNT</c> mark only
/// covers its own mount, so <c>/</c> alone would miss every other volume).
/// If init fails or no mount can be marked (EPERM, ENOSYS, non-Linux) we log
/// "polling only" and stay idle; the /proc poller
/// (<see cref="ProcessMonitorService"/>) remains the failsafe.
///
/// Dedup: before emitting, we call <see cref="IPidTracker.TryMarkNew"/>. If the
/// poller already claimed the PID, we skip. This is what lets both sources run
/// side by side without double-firing.
///
/// On <c>FAN_Q_OVERFLOW</c> (kernel dropped events) we re-add the mark so we
/// don't miss the next burst.
/// </summary>
public sealed class FanotifyProcessService : IEventSource
{
    /// <summary>Read buffer: room for several fanotify events (24 bytes each) per read.</summary>
    private const int ReadBufferSize = 8192;

    /// <summary>poll(2) timeout: short enough to keep shutdown responsive, long enough to avoid busy-waiting.</summary>
    private const int PollTimeoutMs = 500;

    private readonly ILogger _logger = Log.ForContext<FanotifyProcessService>();
    private readonly SherrifOptions _options;
    private readonly IPidTracker _tracker;
    private int _fd = -1;
    private List<string> _mountPoints = new(); // mount points we added FAN_MARK_MOUNT marks to
    private PollFd _pollFd; // field (not local) so its address is stable across awaits
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public event Action<SherrifEvent>? EventEmitted;

    public FanotifyProcessService(SherrifOptions options, IPidTracker tracker)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _tracker = tracker ?? throw new ArgumentNullException(nameof(tracker));
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _loop = Task.Run(() => WatchLoopAsync(_cts.Token));
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _cts?.Cancel();
        return _loop ?? Task.CompletedTask;
    }

    private async Task WatchLoopAsync(CancellationToken ct)
    {
        // Probe: fanotify_init + fanotify_mark on /.
        // FAN_CLASSIC (0) = classic events (one struct fanotify_event per event).
        // Second arg (event_f_flags, kernel >= 5.8): open mode for the event
        // file — O_RDONLY is the conventional choice.
        try
        {
            _fd = LinuxSyscalls.FanotifyInit(LinuxSyscalls.FAN_CLASSIC, LinuxSyscalls.O_RDONLY);
        }
        catch (DllNotFoundException)
        {
            _logger.Information("fanotify not available — polling only (non-Linux host).");
            return;
        }
        catch (Exception ex)
        {
            _logger.Information("fanotify_init failed ({0}) — polling only.", ex.Message);
            return;
        }

        if (_fd < 0)
        {
            _logger.Information("fanotify_init returned an invalid fd ({0}) — polling only.", LinuxSyscalls.ErrnoName(LinuxSyscalls.Errno));
            return;
        }

        // A FAN_MARK_MOUNT mark only covers its own mount, so marking "/" alone
        // misses every other mount (separate volumes, containers, tmpfs, ...).
        // Read /proc/mounts and add a mark to each mount point.
        var mountPoints = ReadMountPoints();
        if (mountPoints.Count == 0)
        {
            _logger.Information("No mount points found in /proc/mounts — polling only.");
            CloseFd();
            return;
        }

        var marked = 0;
        var failed = 0;
        foreach (var mount in mountPoints)
        {
            // FAN_MARK_ADD | FAN_MARK_MOUNT: add a per-mount mark for
            // FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD.
            var markResult = LinuxSyscalls.FanotifyMark(
                _fd,
                LinuxSyscalls.FAN_MARK_ADD | LinuxSyscalls.FAN_MARK_MOUNT,
                LinuxSyscalls.FAN_OPEN_EXEC | LinuxSyscalls.FAN_EVENT_ON_CHILD,
                -100, // AT_FDCWD-equivalent: mark by path
                mount);

            if (markResult < 0)
            {
                failed++;
                _logger.Debug("fanotify_mark failed for {0} ({1}).", mount, LinuxSyscalls.ErrnoName(LinuxSyscalls.Errno));
                continue;
            }

            marked++;
            _mountPoints.Add(mount);
        }

        if (marked == 0)
        {
            _logger.Information("fanotify_mark failed on every mount point ({0}) — polling only (insufficient privileges?).", LinuxSyscalls.ErrnoName(LinuxSyscalls.Errno));
            CloseFd();
            return;
        }

        if (failed > 0)
        {
            _logger.Warning("fanotify_mark failed for {0} of {1} mount points.", failed, mountPoints.Count);
        }

        _logger.Information("Fanotify process service started (realtime process detection, {0} mount points marked).", marked);

        var buffer = new byte[ReadBufferSize];
        _pollFd = new PollFd { Fd = _fd, Events = LinuxSyscalls.POLLRDNORM };
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int ready;
                unsafe
                {
                    fixed (PollFd* p = &_pollFd)
                    {
                        ready = LinuxSyscalls.Poll(p, 1, PollTimeoutMs);
                    }
                }

                if (ready < 0)
                {
                    continue; // EINTR; retry
                }

                if (ready == 0)
                {
                    continue; // timeout: no events, re-check cancellation
                }

                int n;
                unsafe
                {
                    fixed (byte* p = buffer)
                    {
                        n = LinuxSyscalls.Read(_fd, p, (nint)buffer.Length);
                    }
                }

                if (n < 0)
                {
                    continue; // EAGAIN/EINTR; nothing to do this tick
                }

                if (n == 0)
                {
                    break; // fd closed
                }

                var (pids, overflow) = ParseEvents(buffer, n);
                foreach (var pid in pids)
                {
                    HandleChild(pid);
                }

                if (overflow)
                {
                    // The kernel dropped events: re-add the marks so we don't
                    // miss the next burst.
                    _logger.Warning("fanotify queue overflow — re-adding marks ({0} mount points).", _mountPoints.Count);
                    foreach (var mount in _mountPoints)
                    {
                        LinuxSyscalls.FanotifyMark(
                            _fd,
                            LinuxSyscalls.FAN_MARK_ADD | LinuxSyscalls.FAN_MARK_MOUNT,
                            LinuxSyscalls.FAN_OPEN_EXEC | LinuxSyscalls.FAN_EVENT_ON_CHILD,
                            -100,
                            mount);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // normal shutdown
        }
        finally
        {
            CloseFd();
            _logger.Information("Fanotify process service stopped.");
        }
    }

    /// <summary>
    /// Reads /proc/mounts and returns the mount points to mark.
    /// Format per line: <c>device mountpoint fstype options dump pass</c>.
    /// Pseudo-filesystems (proc, sysfs, cgroup, ...) are skipped — nothing
    /// executable lives on them. Mount points may contain escaped whitespace
    /// (\040, \011, \012) which we unescape.
    /// </summary>
    private static List<string> ReadMountPoints()
    {
        var mounts = new List<string>();
        try
        {
            foreach (var line in File.ReadLines("/proc/mounts"))
            {
                var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 3)
                {
                    continue;
                }

                // Skip pseudo-filesystems: no executables can live on them.
                if (PseudoFileSystems.Contains(fields[2], StringComparer.Ordinal))
                {
                    continue;
                }

                var mountPoint = UnescapeMountPoint(fields[1]);
                if (mountPoint.Length == 0)
                {
                    continue;
                }

                if (!mounts.Contains(mountPoint, StringComparer.Ordinal))
                {
                    mounts.Add(mountPoint);
                }
            }
        }
        catch (Exception)
        {
            // /proc/mounts unreadable (non-Linux host): caller falls back to polling.
        }

        return mounts;
    }

    /// <summary>
    /// Unescapes the octal escapes the kernel uses in /proc/mounts for
    /// whitespace: \040 (space), \011 (tab), \012 (newline).
    /// </summary>
    private static string UnescapeMountPoint(string raw)
    {
        if (raw.IndexOf('\\') < 0)
        {
            return raw;
        }

        var sb = new System.Text.StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 3 < raw.Length && raw[i + 1] == '0')
            {
                var code = raw[i + 2] - '0';
                if (code >= 0 && code <= 7)
                {
                    code = code * 8 + (raw[i + 3] - '0');
                    if (code >= 0 && code <= 7)
                    {
                        sb.Append((char)code);
                        i += 3;
                        continue;
                    }
                }
            }

            sb.Append(raw[i]);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Filesystem types that never hold executables (kernel virtual filesystems).
    /// </summary>
    private static readonly HashSet<string> PseudoFileSystems = new(StringComparer.Ordinal)
    {
        "proc", "sysfs", "cgroup", "cgroup2", "devtmpfs", "devpts", "mqueue",
        "hugetlbfs", "securityfs", "debugfs", "tracefs", "pstore", "bpf",
        "configfs", "fusectl", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs",
        "sunrpc", "efivars", "ramfs", "selinuxfs", "fuse.portal", "swap",
    };

    /// <summary>
    /// Handles a single child PID from a fanotify event: claims it through the
    /// shared tracker, reads /proc/&lt;pid&gt; for full info, and emits.
    /// </summary>
    private void HandleChild(int pid)
    {
        if (pid <= 0)
        {
            return; // kernel thread or invalid
        }

        // Claim the PID: if the poller already saw it, it owns the event.
        if (!_tracker.TryMarkNew(pid))
        {
            return;
        }

        var evt = TryReadProcess(pid, DateTime.UtcNow);
        if (evt is null)
        {
            // Process exited between the fanotify event and our read.
            // Release the claim so a reused PID can be claimed again.
            _tracker.Forget(pid);
            return;
        }

        Raise(evt);
    }

    /// <summary>
    /// Reads /proc/&lt;pid&gt; for comm, ppid, uid, cmdline, exe, cwd.
    /// Returns null if the process is gone or unreadable.
    /// </summary>
    private static ProcessEvent? TryReadProcess(int pid, DateTime nowUtc)
    {
        try
        {
            var procDir = Path.Combine("/proc", pid.ToString());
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
                args = File.ReadAllText(Path.Combine(procDir, "cmdline")).Replace('\0', ' ').Trim();
            }
            catch (Exception)
            {
                // leave empty
            }

            // Resolve the parent's comm at event time: the parent may not be
            // in any cache (e.g. it was spawned before we started, or the
            // poller never claimed it), so read /proc/<ppid>/comm directly.
            var parentName = ProcReader.ReadComm(ppid);

            return new ProcessEvent(pid, ppid, parentName, comm,
                ReadLinkTarget(Path.Combine(procDir, "exe")),
                ReadLinkTarget(Path.Combine(procDir, "cwd")),
                uid, args, nowUtc);
        }
        catch (Exception)
        {
            return null;
        }
    }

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

    /// <summary>
    /// Parses a raw fanotify read buffer into child PIDs.
    /// Returns the PIDs and whether a FAN_Q_OVERFLOW was seen.
    /// </summary>
    private (List<int> Pids, bool Overflow) ParseEvents(byte[] buffer, int count)
    {
        var pids = new List<int>();
        var overflow = false;
        var offset = 0;

        while (offset + LinuxSyscalls.FANOTIFY_EVENT_SIZE <= count)
        {
            // struct fanotify_event { u64 ino; u64 mask; u32 flags; u32 pid; }
            var mask = BitConverter.ToUInt64(buffer, offset + 8);
            var pid = BitConverter.ToInt32(buffer, offset + 20);

            if ((mask & LinuxSyscalls.FAN_Q_OVERFLOW) != 0)
            {
                overflow = true;
            }

            if ((mask & (LinuxSyscalls.FAN_OPEN_EXEC | LinuxSyscalls.FAN_EVENT_ON_CHILD)) != 0)
            {
                pids.Add(pid);
            }

            offset += LinuxSyscalls.FANOTIFY_EVENT_SIZE;
        }

        return (pids, overflow);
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
            _logger.Error("Event subscriber threw: {0}", ex.Message);
        }
    }

    private void CloseFd()
    {
        if (_fd < 0)
        {
            return;
        }

        try
        {
            LinuxSyscalls.Close(_fd);
        }
        catch (DllNotFoundException)
        {
            // non-Linux: nothing to close
        }
        catch (Exception)
        {
            // best effort
        }
        finally
        {
            _fd = -1;
        }
    }
}
