using System.Text;
using Sherrif.Interfaces;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Watches the configured <c>watchPaths</c> with inotify (libc P/Invoke) and
/// emits a <see cref="FileEvent"/> for each CREATE/MODIFY/ATTRIB/MOVED_TO.
///
/// inotify is event-driven (no polling), so a dropped file is caught the moment
/// it lands — the "safety net" the /proc poller can't provide for sub-250 ms
/// droppers. On <c>IN_Q_OVERFLOW</c> (the kernel dropped events) we re-scan the
/// watched dirs.
///
/// On non-Linux hosts <c>inotify_init1</c> throws <see cref="DllNotFoundException"/>;
/// we treat that as "not supported" and stay idle rather than crash (the Tester
/// still runs on Windows).
/// </summary>
public sealed class FileWatchService : IEventSource
{
    /// <summary>Event bits we care about (plan §3.1.2: CREATE/MODIFY/ATTRIB/MOVED_TO).</summary>
    private const uint WatchMask =
        LinuxSyscalls.IN_CREATE |
        LinuxSyscalls.IN_MODIFY |
        LinuxSyscalls.IN_ATTRIB |
        LinuxSyscalls.IN_MOVED_TO;

    /// <summary>Read buffer: room for several inotify events (16-byte header + name) per read.</summary>
    private const int ReadBufferSize = 8192;

    private readonly ILogger _logger = Log.ForContext<FileWatchService>();
    private readonly SherrifOptions _options;
    private readonly object _gate = new();
    private readonly Dictionary<int, string> _watchPaths = new(); // wd → watched dir
    private readonly Dictionary<string, int> _pathToPid = new(); // file path → pid holding it open
    private int _rebuildInProgress;
    private int _fd = -1;
    private PollFd _pollFd; // field (not local) so its address is stable across awaits
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public event Action<SherrifEvent>? EventEmitted;

    public FileWatchService(SherrifOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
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

    /// <summary>poll(2) timeout: short enough to keep shutdown responsive, long enough to avoid busy-waiting.</summary>
    private const int PollTimeoutMs = 500;

    private async Task WatchLoopAsync(CancellationToken ct)
    {
        try
        {
            _fd = LinuxSyscalls.InotifyInit1(0);
        }
        catch (DllNotFoundException)
        {
            _logger.Error("inotify not available — file watching is only supported on Linux.");
            return;
        }
        catch (Exception ex)
        {
            _logger.Error("inotify_init1 failed: {0}", ex.Message);
            return;
        }

        if (_fd < 0)
        {
            _logger.Error("inotify_init1 returned an invalid fd.");
            return;
        }

        AddWatches();
        _logger.Information("File watch started ({0} path(s) watched).", _watchPaths.Count);

        var buffer = new byte[ReadBufferSize];
        _pollFd = new PollFd { Fd = _fd, Events = LinuxSyscalls.POLLRDNORM };
        try
        {
            while (!ct.IsCancellationRequested)
            {
                // Wait up to PollTimeoutMs for the fd to become readable. A short
                // timeout keeps shutdown responsive: the loop re-checks
                // cancellation every tick instead of blocking in read(2) forever.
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
                    // EINTR (interrupted by a signal) is normal; retry.
                    continue;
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

                var (events, overflow) = ParseEvents(buffer, n);
                foreach (var evt in events)
                {
                    Raise(evt);
                }

                if (overflow)
                {
                    // The kernel dropped events: re-establish watches so we don't
                    // miss the next burst.
                    _logger.Warning("inotify queue overflow — re-scanning watched paths.");
                    Rescan();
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
            _logger.Information("File watch stopped.");
        }
    }

    private void AddWatches()
    {
        foreach (var path in _options.WatchPaths)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            // The shipped config lists paths that are useful on some distros
            // but absent on others (e.g. /var/lib/docker, /etc/ssh/sshd_config).
            // A missing path is expected — skip it quietly.
            if (!PathExists(path))
            {
                continue;
            }

            var wd = LinuxSyscalls.InotifyAddWatch(_fd, path, WatchMask);
            if (wd < 0)
            {
                // The path exists but the watch still failed (e.g. EACCES) —
                // that is a real problem worth surfacing.
                _logger.Warning("inotify_add_watch failed for '{0}' ({1}).", path, LinuxSyscalls.ErrnoName(LinuxSyscalls.Errno));
                continue;
            }

            lock (_gate)
            {
                _watchPaths[wd] = path;
            }
        }
    }

    /// <summary>True if the path exists as a file or directory (watch paths may be either).</summary>
    private static bool PathExists(string path)
    {
        try
        {
            return File.Exists(path) || Directory.Exists(path);
        }
        catch
        {
            // Invalid characters or other path errors: treat as "not present".
            return false;
        }
    }

    /// <summary>
    /// After an overflow, drop and re-add every watch. Re-adding is idempotent
    /// (the kernel returns the same wd for an existing watch) and guarantees we
    /// are watching again even if a watch was lost.
    /// </summary>
    private void Rescan()
    {
        List<int> wds;
        lock (_gate)
        {
            wds = _watchPaths.Keys.ToList();
        }

        foreach (var wd in wds)
        {
            LinuxSyscalls.InotifyRmWatch(_fd, wd);
        }

        lock (_gate)
        {
            _watchPaths.Clear();
        }

        AddWatches();
    }

    /// <summary>
    /// Parses a raw inotify read buffer into <see cref="FileEvent"/>s.
    /// Returns the events and whether an IN_Q_OVERFLOW was seen.
    /// </summary>
    private (List<FileEvent> Events, bool Overflow) ParseEvents(byte[] buffer, int count)
    {
        var events = new List<FileEvent>();
        var overflow = false;
        var offset = 0;

        while (offset + LinuxSyscalls.INOTIFY_EVENT_SIZE <= count)
        {
            var wd = BitConverter.ToInt32(buffer, offset);
            var mask = BitConverter.ToUInt32(buffer, offset + 4);
            var len = BitConverter.ToUInt32(buffer, offset + 12);
            var nameOffset = offset + LinuxSyscalls.INOTIFY_EVENT_SIZE;

            if ((mask & LinuxSyscalls.IN_Q_OVERFLOW) != 0)
            {
                overflow = true;
            }

            // Only surface the event kinds we care about; skip IN_IGNORED and the rest.
            if ((mask & WatchMask) != 0)
            {
                var name = string.Empty;
                if (len > 0 && nameOffset + (int)len <= count)
                {
                    // name is NUL-terminated; strip the trailing NUL.
                    var nameBytes = new byte[(int)len];
                    Buffer.BlockCopy(buffer, nameOffset, nameBytes, 0, (int)len);
                    var nul = Array.IndexOf(nameBytes, (byte)0);
                    if (nul >= 0)
                    {
                        nameBytes = nameBytes[..nul];
                    }
                    name = Encoding.UTF8.GetString(nameBytes);
                }

                string? fullPath = null;
                lock (_gate)
                {
                    if (_watchPaths.TryGetValue(wd, out var dir))
                    {
                        fullPath = string.IsNullOrEmpty(name) ? dir : Path.Combine(dir, name);
                    }
                }

                if (fullPath is not null)
                {
                    // inotify events carry no pid/uid — attribute the event to the
                    // process holding the file open (see M10/M11 in the Tester).
                    var (pid, uid) = ResolvePidAndUid(fullPath);
                    events.Add(new FileEvent(fullPath, MaskName(mask), pid, uid));
                }
            }

            offset += LinuxSyscalls.INOTIFY_EVENT_SIZE + (int)len;
        }

        return (events, overflow);
    }

    /// <summary>Maps the inotify mask to the human-readable name the engine matches on.</summary>
    private static string MaskName(uint mask)
    {
        if ((mask & LinuxSyscalls.IN_CREATE) != 0) return "CREATE";
        if ((mask & LinuxSyscalls.IN_MODIFY) != 0) return "MODIFY";
        if ((mask & LinuxSyscalls.IN_ATTRIB) != 0) return "ATTRIB";
        if ((mask & LinuxSyscalls.IN_MOVED_TO) != 0) return "MOVED_TO";
        return "OTHER";
    }

    /// <summary>
    /// Resolves the pid/uid responsible for a file event. inotify reports
    /// neither, so the event is attributed to the process that currently has
    /// the file open (scanning /proc/&lt;pid&gt;/fd), mirroring
    /// <see cref="NetworkMonitorService"/>. Best effort: a process that already
    /// closed the file resolves to (null, null).
    /// </summary>
    private (int? Pid, int? Uid) ResolvePidAndUid(string fullPath)
    {
        try
        {
            lock (_gate)
            {
                if (_pathToPid.TryGetValue(fullPath, out var pid))
                {
                    return (pid, ProcReader.ReadUid(pid));
                }
            }

            // Cache miss: rebuild the map once (another thread may already be doing it).
            if (Interlocked.Exchange(ref _rebuildInProgress, 1) == 0)
            {
                try
                {
                    Task.Run(() => RebuildPathToPidMap()).Wait();
                }
                finally
                {
                    Interlocked.Exchange(ref _rebuildInProgress, 0);
                }
            }

            lock (_gate)
            {
                int pid = 0;
                if (_pathToPid.TryGetValue(fullPath, out pid))
                {
                    return (pid, ProcReader.ReadUid(pid));
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Error("FileWatchService Exception {0}", ex);
        }
        return (null, null);
    }

    /// <summary>
    /// Rebuilds the file-path → pid map by scanning every process's open file
    /// descriptors. Only real file targets are kept (skips socket:[, pipe:[,
    /// anon_inode:, ...).
    /// </summary>
    private void RebuildPathToPidMap()
    {
        var map = new Dictionary<string, int>();

        foreach (var procDir in ProcReader.SafeEnumerate("/proc"))
        {
            var name = Path.GetFileName(procDir);
            if (!int.TryParse(name, out var pid))
            {
                continue; // not a process dir
            }

            foreach (var fd in ProcReader.SafeEnumerate(Path.Combine(procDir, "fd")))
            {
                var target = ProcReader.ReadLinkTarget(fd);
                if (!target.StartsWith("/", StringComparison.Ordinal))
                {
                    continue; // socket:[, pipe:[, anon_inode:, ...
                }

                map.TryAdd(target, pid);
            }
        }

        lock (_gate)
        {
            _pathToPid.Clear();
            foreach (var (path, pid) in map)
            {
                _pathToPid[path] = pid;
            }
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
            // A misbehaving subscriber must never take the watch loop down.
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
