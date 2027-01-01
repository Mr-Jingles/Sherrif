using System.Text.Json;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;
using Tester;

// Route service log output into a list instead of the console (also lets us assert on it).
var capturedLogs = new List<string>();
var logLock = new object();
Log.DefaultSink = line => { lock (logLock) { capturedLogs.Add(line); } };

// The JSONL alert sink (Phase 5) appends to options.AlertLogPath. On this
// (Windows) test host the default /var/log/sherrif/alerts.jsonl would resolve
// to an unwanted C:\var\... path, so every SherrifOptions instance in the
// Tester is pointed at a temp file instead. The dedicated sink check (Part K)
// uses its own temp path and asserts on the written JSON line.
var tempAlertLog = Path.Combine(Path.GetTempPath(), $"sherrif-tester-alerts-{Guid.NewGuid():N}.jsonl");

var ctx = new TestContext(); 

// ---------------------------------------------------------------------------
// Part A: configuration — source-generated (trim-safe) deserialization.
// ---------------------------------------------------------------------------
PartA.Run(ctx);

// ---------------------------------------------------------------------------
// Part B: HostService boots and shuts down gracefully.
// ---------------------------------------------------------------------------
SherrifOptions? options = null;
var deserialized = false;
var configPath = Path.Combine(AppContext.BaseDirectory, "sherrif.json");
try
{
    options = JsonSerializer.Deserialize(File.ReadAllText(configPath), SherrifJsonContext.Default.SherrifOptions);
    deserialized = options != null;
    // Point the JSONL sink at a temp file so the (Windows) test host never
    // writes to C:\var\log\sherrif\... (the shipped default).
    if (options != null) options.AlertLogPath = tempAlertLog;
}
catch (Exception ex)
{
    Console.WriteLine($"  (deserialization failed: {ex.Message})");
}

PartB.RunAsync(ctx, options).Wait();

// ---------------------------------------------------------------------------
// Part C: BehaviorEngine — pure matching, correlation, cooldown, allowlist.
// Each check gets a fresh engine so window/cooldown state never leaks between
// scenarios (the engine is the only stateful piece under test).
// ---------------------------------------------------------------------------

PartC.Run(ctx);

// ---------------------------------------------------------------------------
// Part D: ResponseService — dry-run gating and the kill path, with a fake
// killer standing in for libc kill(2). Drive the real service with fakes,
// assert on calls + captured logs.
// ---------------------------------------------------------------------------

PartD.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part E: HostService end-to-end — a scripted source drives the REAL engine +
// response pipeline (dry-run, so no syscall is attempted on this host).
// ---------------------------------------------------------------------------
PartE.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part F: scenario 2 — cron write → Quarantine. A scripted FileEvent (a cron
// file being created) drives the REAL engine + response pipeline. The rule
// fires with severity Quarantine; the response moves the file under the
// quarantine dir and chmod 000s it. A fake runner records the mv/chmod so no
// real file is touched on this host.
// ---------------------------------------------------------------------------
PartF.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part G: scenario 3 — beacon → NetBlock. A scripted burst of SYN-SENT
// connections to a non-standard port drives the REAL engine + response
// pipeline. The rule fires with severity NetBlock; the response inserts an
// iptables DROP rule. A fake runner records the exact iptables invocation so
// no real firewall is touched on this host.
// ---------------------------------------------------------------------------

PartG.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part H: scenario 4 — cooldown end-to-end. Two identical beacon bursts for
// the same remote endpoint within the cooldown window: the first fires and
// is netblocked, the second is suppressed (no second alert, no second
// iptables insert).
// ---------------------------------------------------------------------------

PartH.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part I: IptablesService — direct checks of the jail/unjail/list state
// machine, driven by a runner that returns canned `iptables -S OUTPUT` output
// (so IsJailed/GetJailedIps see a consistent chain state across calls).
// ---------------------------------------------------------------------------

PartI.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part J: NetworkMonitorService — /proc/net/tcp{,6} line parsing (the same
// parser the poll loop uses; exercised via the test seam on this host).
// ---------------------------------------------------------------------------

PartJ.Run(ctx);

// ---------------------------------------------------------------------------
// Part K: JSONL alert sink (Phase 5) — AlertAsync appends one JSON line per
// alert to options.AlertLogPath. Verified in isolation with a fresh file so we
// can assert on the exact bytes written (the shared temp file above is used by
// the other parts and would carry their alerts too).
// ---------------------------------------------------------------------------

PartK.RunAsync(ctx).Wait();

// ---------------------------------------------------------------------------
// Part L: known-good programs — these should NOT trigger any rules.
// Tests the allowlist logic and ensures legitimate tools are not flagged.
// Rules are loaded from the shipped sherrif.json to verify the default config is sane.
// ---------------------------------------------------------------------------

PartL.Run(ctx);

// ---------------------------------------------------------------------------
// Part M: known malware patterns — these SHOULD trigger appropriate rules.
// Tests detection coverage against real-world attack behaviors.
// Rules are loaded from the shipped sherrif.json to verify the default config is sane.
// ---------------------------------------------------------------------------

PartM.Run(ctx);

// ---------------------------------------------------------------------------
Console.WriteLine();
if (ctx.Failures == 0)
{
    Console.WriteLine("ALL TESTS PASSED");
    return 0;
}
Console.WriteLine($"{ctx.Failures} TEST(S) FAILED");
return 1;

// ---------------------------------------------------------------------------
// Test doubles (top-level statements must precede type declarations).
// ---------------------------------------------------------------------------

/// <summary>Records kill requests instead of signalling (stands in for libc kill(2)).</summary>
internal sealed class RecordingKiller : IProcessKiller
{
    public List<(int Pid, TimeSpan GracePeriod)> Calls { get; } = new();

    /// <summary>When set, the next call reports failure and is cleared.</summary>
    public bool FailNext { get; set; }

    public Task<bool> KillAsync(int pid, TimeSpan gracePeriod, CancellationToken cancellationToken = default)
    {
        var fail = FailNext;
        FailNext = false;
        Calls.Add((pid, gracePeriod));
        return Task.FromResult(!fail);
    }
}

/// <summary>
/// Emits a canned event sequence when started, driving the real engine +
/// response.
///
/// Test-only (report: "ScriptedEventSource not thread-safe — document as
/// test-only"): this source is single-threaded by design — <see cref="StartAsync"/>
/// walks the event list on one task and raises <see cref="EventEmitted"/>
/// inline. It is NOT safe to start two instances concurrently against the same
/// engine, nor to mutate <c>_events</c> after construction. It exists solely to
/// drive deterministic scenarios in the Tester; production uses the Linux
/// /proc-based sources (process, file, network), which are thread-safe.
/// </summary>
internal sealed class ScriptedEventSource : IEventSource
{
    private readonly int _gapMs;
    private readonly SherrifEvent[] _events;

    public event Action<SherrifEvent>? EventEmitted;

    public ScriptedEventSource(int gapMs, params SherrifEvent[] events)
    {
        _gapMs = gapMs;
        _events = events;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        foreach (var evt in _events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await Task.Delay(_gapMs, cancellationToken).ConfigureAwait(false);
            EventEmitted?.Invoke(evt);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>
/// Records every command it would run (mv, chmod, iptables) and reports success,
/// instead of executing — so the Tester can assert on the exact invocations
/// without touching the real filesystem.
/// </summary>
internal sealed class RecordingCommandRunner : ICommandRunner
{
    public List<(string FileName, List<string> Args)> Invocations { get; } = new();

    public Task<CommandResult> RunAsync(string fileName, IEnumerable<string> arguments, bool supressOutput = false, CancellationToken cancellationToken = default)
    {
        Invocations.Add((fileName, arguments.ToList()));
        return Task.FromResult(new CommandResult(0, string.Empty, string.Empty));
    }
}

/// <summary>
/// Like <see cref="RecordingCommandRunner"/> but also returns canned
/// `iptables -S OUTPUT` / `ip6tables -S OUTPUT` output, so the IptablesService
/// state checks (IsJailed / GetJailedIps) see a consistent chain state across
/// calls.
/// </summary>
internal sealed class CannedCommandRunner : ICommandRunner
{
    public List<(string FileName, List<string> Args)> Invocations { get; } = new();

    /// <summary>Stdout returned for `iptables -S OUTPUT`.</summary>
    public string ListOutput { get; set; } = string.Empty;

    /// <summary>Stdout returned for `ip6tables -S OUTPUT`.</summary>
    public string ListOutput6 { get; set; } = string.Empty;

    public Task<CommandResult> RunAsync(string fileName, IEnumerable<string> arguments, bool supressOutput = false, CancellationToken cancellationToken = default)
    {
        var args = arguments.ToList();
        Invocations.Add((fileName, args));

        if (args.Count >= 2 && args[0] == "-S" && args[1] == "OUTPUT")
        {
            var output = fileName == "ip6tables" ? ListOutput6 : ListOutput;
            return Task.FromResult(new CommandResult(0, output, string.Empty));
        }

        return Task.FromResult(new CommandResult(0, string.Empty, string.Empty));
    }
}
