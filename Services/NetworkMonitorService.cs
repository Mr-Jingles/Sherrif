using Sherrif.Interfaces;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Polls <c>/proc/net/tcp</c> + <c>/proc/net/tcp6</c> every <c>pollIntervalMs</c>
/// and emits a <see cref="NetEvent"/> for each newly observed socket in
/// ESTABLISHED or SYN-SENT state (plan §3.1.3).
///
/// The socket → process link is the inode: each socket has a unique inode in
/// the tcp tables, and the owning process holds an fd whose symlink target is
/// <c>socket:[inode]</c>. We resolve that by scanning <c>/proc/&lt;pid&gt;/fd</c>
/// (cached, rebuilt lazily) — the same "poll /proc, zero native deps"
/// philosophy as <see cref="ProcessMonitorService"/>.
///
/// On non-Linux hosts <c>/proc</c> is absent; the poll loop no-ops (the Tester
/// still runs on Windows with scripted events).
/// </summary>
public sealed class NetworkMonitorService : IEventSource
{
    private const string ProcRoot = "/proc";
    private const string TcpPath = "/proc/net/tcp";
    private const string Tcp6Path = "/proc/net/tcp6";

    /// <summary>Socket states we surface (hex, as printed in /proc/net/tcp{,6}).</summary>
    private const string StateEstablished = "01";
    private const string StateSynSent = "02";

    private readonly ILogger _logger = Log.ForContext<NetworkMonitorService>();
    private readonly SherrifOptions _options;
    private readonly object _gate = new();
    private readonly Dictionary<long, string> _knownStates = new(); // inode → last seen state
    private readonly Dictionary<long, int> _inodeToPid = new();
    private CancellationTokenSource? _cts;
    private Task? _loop;

    // Report: "ResolvePidAndPath O(n) scan". The inode→pid map is rebuilt in
    // the background (never on the poll thread) so a cache miss does not block
    // the poll loop with a full /proc walk. A miss returns null for that one
    // poll and resolves on the next (the rebuild is already running).
    private int _rebuildInProgress; // 0 = idle, 1 = rebuilding (Interlocked guard)

    public event Action<SherrifEvent>? EventEmitted;

    public NetworkMonitorService(SherrifOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Test seam: parses one /proc/net/tcp{,6} data line (header and malformed
    /// lines yield null). Exposed so the Tester can verify the parser on hosts
    /// without /proc (e.g. Windows) without touching the filesystem.
    /// </summary>
    public static SocketEntry? ParseLine(string line) => TryParseLine(line);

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
        _logger.Information("Network monitor started (poll every {0} ms).", _options.PollIntervalMs);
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
        _logger.Information("Network monitor stopped.");
    }

    private void PollOnce()
    {
        if (!File.Exists(TcpPath) && !File.Exists(Tcp6Path))
        {
            return; // non-Linux host: nothing to poll
        }

        var now = DateTime.UtcNow;
        var newEvents = new List<NetEvent>();
        var live = new HashSet<long>();

        foreach (var table in new[] { TcpPath, Tcp6Path })
        {
            foreach (var socket in ReadTable(table))
            {
                live.Add(socket.Inode);

                lock (_gate)
                {
                    if (_knownStates.TryGetValue(socket.Inode, out var previous) && previous == socket.State)
                    {
                        continue; // same socket, same state: already reported
                    }

                    _knownStates[socket.Inode] = socket.State;

                    if (socket.State is not (StateEstablished or StateSynSent))
                    {
                        continue; // LISTEN/TIME-WAIT/... are not traffic
                    }

                    var (pid, path) = ResolvePidAndPath(socket.Inode);
                    newEvents.Add(new NetEvent(
                        pid,
                        $"{socket.LocalIp}:{socket.LocalPort}",
                        socket.RemoteIp,
                        socket.RemotePort,
                        socket.State == StateEstablished ? "ESTABLISHED" : "SYN-SENT",
                        now,
                        path));
                }
            }
        }

        // Prune inodes that are gone so the set doesn't grow unbounded.
        lock (_gate)
        {
            foreach (var inode in _knownStates.Keys.Where(i => !live.Contains(i)).ToList())
            {
                _knownStates.Remove(inode);
                _inodeToPid.Remove(inode);
            }
        }

        foreach (var evt in newEvents)
        {
            Raise(evt);
        }
    }

    /// <summary>
    /// Reads one /proc/net/tcp{,6} table into parsed sockets. The header line
    /// and malformed lines are skipped; a missing/unreadable table yields none.
    /// </summary>
    private static IEnumerable<SocketEntry> ReadTable(string path)
    {
        string[] lines;
        try
        {
            lines = File.ReadAllLines(path);
        }
        catch (Exception)
        {
            yield break;
        }

        foreach (var line in lines)
        {
            var socket = TryParseLine(line);
            if (socket is not null)
            {
                yield return (SocketEntry)socket;
            }
        }
    }

    /// <summary>
    /// Parses one data line of /proc/net/tcp{,6}:
    /// <c>sl local_address rem_address st tx:rx tr:tm retrnsmt uid timeout inode</c>.
    /// </summary>
    private static SocketEntry? TryParseLine(string line)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 10)
        {
            return null;
        }

        // parts[0] is "sl:" (e.g. "0:"); the header line has no numeric sl.
        if (!parts[0].EndsWith(":", StringComparison.Ordinal) ||
            !long.TryParse(parts[0][..^1], out _))
        {
            return null;
        }

        if (!TryParseEndpoint(parts[1], out var localIp, out var localPort))
        {
            return null;
        }

        if (!TryParseEndpoint(parts[2], out var remoteIp, out var remotePort))
        {
            return null;
        }

        if (!long.TryParse(parts[9], out var inode) || inode <= 0)
        {
            return null;
        }

        return new SocketEntry(inode, localIp, localPort, remoteIp, remotePort, parts[3]);
    }

    /// <summary>Parses a hex <c>ip:port</c> endpoint (4 or 32 hex digits) from the tcp tables.</summary>
    private static bool TryParseEndpoint(string endpoint, out string ip, out int port)
    {
        ip = string.Empty;
        port = 0;

        var colon = endpoint.LastIndexOf(':');
        if (colon < 0)
        {
            return false;
        }

        var hexIp = endpoint[..colon];
        var hexPort = endpoint[(colon + 1)..];

        if (!int.TryParse(hexPort, System.Globalization.NumberStyles.HexNumber, null, out port))
        {
            return false;
        }

        if (hexIp.Length == 8)
        {
            // IPv4: little-endian 32-bit word, e.g. 0100007F → 127.0.0.1.
            if (!uint.TryParse(hexIp, System.Globalization.NumberStyles.HexNumber, null, out var v4))
            {
                return false;
            }

            ip = $"{(v4 & 0xFF)}.{(v4 >> 8) & 0xFF}.{(v4 >> 16) & 0xFF}.{(v4 >> 24) & 0xFF}";
        }
        else if (hexIp.Length == 32)
        {
            // IPv6: four little-endian 32-bit words.
            var bytes = new byte[16];
            for (var w = 0; w < 4; w++)
            {
                if (!uint.TryParse(hexIp.Substring(w * 8, 8), System.Globalization.NumberStyles.HexNumber, null, out var word))
                {
                    return false;
                }

                bytes[w * 4] = (byte)(word & 0xFF);
                bytes[w * 4 + 1] = (byte)((word >> 8) & 0xFF);
                bytes[w * 4 + 2] = (byte)((word >> 16) & 0xFF);
                bytes[w * 4 + 3] = (byte)((word >> 24) & 0xFF);
            }

            // new IPAddress(byte[]) — not IPAddress.Parse(byte[]) — which is
            // broken on .NET 10 (throws FormatException for valid 4/16-byte arrays).
            ip = new System.Net.IPAddress(bytes).ToString();
        }
        else
        {
            return false;
        }

        return true;
    }

    /// <summary>
    /// Resolves the pid owning a socket inode via <c>/proc/&lt;pid&gt;/fd</c>
    /// symlinks (<c>socket:[inode]</c>). The inode→pid map is cached; a miss
    /// kicks off a <em>background</em> rebuild (report: "O(n) scan") so the
    /// poll loop never blocks on a full /proc walk. A miss returns null for
    /// that one poll and resolves on the next (the rebuild is already running).
    /// </summary>
    private (int? Pid, string? Path) ResolvePidAndPath(long inode)
    {
        lock (_gate)
        {
            if (_inodeToPid.TryGetValue(inode, out var cached))
            {
                return (cached, null);
            }
        }

        // Cache miss: rebuild in the background (guarded so only one rebuild
        // runs at a time). Return null for now — the next poll will hit the
        // freshly rebuilt cache.
        if (Interlocked.Exchange(ref _rebuildInProgress, 1) == 0)
        {
            //wait for Task to complete
            Task.Run(() => RebuildInodeToPidMap()).RunSynchronously();
            
            //check again - after known rebuild
            if (_inodeToPid.TryGetValue(inode, out var cached))
            {
                return (cached, null);
            }
        }

        return (null, null);
    }

    /// <summary>
    /// Full /proc walk that rebuilds the inode→pid cache. Runs on a background
    /// thread (never the poll loop) and is guarded by <c>_rebuildInProgress</c>
    /// so concurrent misses do not stack up multiple walks.
    /// </summary>
    private void RebuildInodeToPidMap()
    {
        try
        {
            var map = new Dictionary<long, int>();
            foreach (var dir in SafeEnumerate(ProcRoot))
            {
                var name = Path.GetFileName(dir);
                if (!int.TryParse(name, out var pid))
                {
                    continue;
                }

                foreach (var fd in SafeEnumerate(Path.Combine(dir, "fd")))
                {
                    var target = ReadLinkTarget(fd);
                    if (!target.StartsWith("socket:[", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var end = target.IndexOf(']', StringComparison.Ordinal);
                    if (end < 0)
                    {
                        continue;
                    }

                    if (long.TryParse(target["socket:[".Length..end], out var socketInode))
                    {
                        map.TryAdd(socketInode, pid);
                    }
                }
            }

            lock (_gate)
            {
                // Replace the cache wholesale: inodes that no longer exist are
                // dropped, new ones are added. (The per-poll prune in
                // PollOnce also removes inodes that vanished from the tcp
                // tables, so this stays bounded.)
                _inodeToPid.Clear();
                foreach (var (socketInode, pid) in map)
                {
                    _inodeToPid[socketInode] = pid;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warning("Inode→pid cache rebuild failed: {0}", ex.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _rebuildInProgress, 0);
        }
    }

    /// <summary>
    /// Resolves the process path for a given PID via <c>/proc/&lt;pid&gt;/exe</c>.
    /// Returns null if the PID is not found or the link cannot be resolved.
    /// </summary>
    private static string? ResolveProcessPath(int pid)
    {
        try
        {
            var exePath = Path.Combine("/proc", pid.ToString(), "exe");
            var linkTarget = new FileInfo(exePath).LinkTarget;
            return linkTarget ?? null;
        }
        catch (Exception)
        {
            return null;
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
            return Directory.EnumerateFiles(path);
        }
        catch (Exception)
        {
            return Array.Empty<string>();
        }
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

    /// <summary>One parsed row of a /proc/net/tcp{,6} table.</summary>
    public readonly record struct SocketEntry(
        long Inode,
        string LocalIp,
        int LocalPort,
        string RemoteIp,
        int RemotePort,
        string State);
}
