using System.Text.Json;
using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Models;
using Sherrif.Services;

// Route service log output into a list instead of the console (also lets us assert on it).
var capturedLogs = new List<string>();
var logLock = new object();
Log.DefaultSink = line => { lock (logLock) { capturedLogs.Add(line); } };

bool LastLogContains(string fragment)
{
    lock (logLock)
    {
        for (var i = capturedLogs.Count - 1; i >= 0; i--)
        {
            if (capturedLogs[i].Contains(fragment, StringComparison.Ordinal)) return true;
        }
    }
    return false;
}

var failures = 0;

void Check(string name, bool condition)
{
    Console.WriteLine($"{(condition ? "PASS" : "FAIL")}  {name}");
    if (!condition) failures++;
}

// ---------------------------------------------------------------------------
// Part A: configuration — source-generated (trim-safe) deserialization.
// ---------------------------------------------------------------------------
var configPath = Path.Combine(AppContext.BaseDirectory, "sherrif.json");
SherrifOptions? options = null;
var deserialized = false;
try
{
    options = JsonSerializer.Deserialize(File.ReadAllText(configPath), SherrifJsonContext.Default.SherrifOptions);
    deserialized = options != null;
}
catch (Exception ex)
{
    Console.WriteLine($"  (deserialization failed: {ex.Message})");
}

Check("sherrif.json deserializes via SherrifJsonContext", deserialized);
Check("pollIntervalMs > 0", options is { PollIntervalMs: > 0 });
Check("dryRun defaults to true in shipped config", options?.DryRun == true);
Check("at least one rule configured", options is { Rules.Count: > 0 });

var validationOk = true;
try
{
    options?.Validate();
}
catch (Exception ex)
{
    validationOk = false;
    Console.WriteLine($"  (validation failed: {ex.Message})");
}
Check("options.Validate() passes", validationOk);

// ---------------------------------------------------------------------------
// Part B: HostService boots and shuts down gracefully.
// ---------------------------------------------------------------------------
var service = new HostService(Options.Create(options ?? new SherrifOptions()));
var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

var started = false;
try
{
    await service.StartAsync(startCts.Token);
    started = true;
}
catch (Exception ex)
{
    Console.WriteLine($"  (StartAsync threw: {ex.Message})");
}
Check("HostService.StartAsync completes", started);
Check("startup logged", LastLogContains("Starting up..."));

// Give the poll loop a moment to tick at least once.
await Task.Delay(600);

var stopped = false;
try
{
    await service.StopAsync(stopCts.Token);
    stopped = true;
}
catch (Exception ex)
{
    Console.WriteLine($"  (StopAsync threw: {ex.Message})");
}
Check("HostService.StopAsync completes", stopped);
Check("shutdown logged", LastLogContains("Stopping service..."));

service.Dispose();

// ---------------------------------------------------------------------------
// Part C: BehaviorEngine — pure matching, correlation, cooldown, allowlist.
// Each check gets a fresh engine so window/cooldown state never leaks between
// scenarios (the engine is the only stateful piece under test).
// ---------------------------------------------------------------------------

SherrifOptions EngineOptions() => new()
{
    PollIntervalMs = 250,
    DryRun = true,
    CooldownSeconds = 60,
    Rules = new List<BehaviorRule>
    {
        new()
        {
            Name = "tmp-dropper",
            Description = "Exec from /tmp that opens a network connection",
            Severity = Severity.Kill,
            Window = TimeSpan.FromSeconds(10),
            MinMatches = 2,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Process, Path = "^/tmp/" },
                new() { Type = EventType.Net }
            }
        },
        new()
        {
            Name = "shell-spawn",
            Severity = Severity.Alert,
            Window = TimeSpan.FromSeconds(30),
            MinMatches = 1,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Process, ProcessName = "^(sh|bash)$" }
            },
            IgnorePaths = new List<string> { "/usr/local/bin" }
        },
        new()
        {
            Name = "beacon",
            Severity = Severity.NetBlock,
            Window = TimeSpan.FromSeconds(30),
            MinMatches = 2,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Net, RemotePort = "7777" }
            }
        },
        new()
        {
            Name = "cron-child",
            Severity = Severity.Alert,
            Window = TimeSpan.FromSeconds(30),
            MinMatches = 1,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Process, ProcessName = "^bash$", ParentProcess = "^cron$" }
            }
        },
        new()
        {
            Name = "non-root-only",
            Severity = Severity.Alert,
            Window = TimeSpan.FromSeconds(30),
            MinMatches = 1,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Process, Uid = 1000 }
            }
        }
    }
};

var t0 = DateTime.UtcNow;

// C1: one condition satisfied is not enough — the Net half must also arrive.
{
    var engine = new BehaviorEngine(EngineOptions());
    var none = engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "/tmp/xmrig --donate", t0), t0);
    Check("dropper: process-from-/tmp alone does not fire", none.Count == 0);

    var fired = engine.Process(new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(1)), t0.AddSeconds(1));
    Check("dropper: process + net within window fires", fired.Count == 1);
    Check("dropper: alert carries rule name + Kill severity",
        fired.Count == 1 && fired[0].RuleName == "tmp-dropper" && fired[0].Severity == Severity.Kill);
}

// C2: cooldown — the same target re-firing within CooldownSeconds is suppressed.
{
    var engine = new BehaviorEngine(EngineOptions());
    engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0), t0);
    var first = engine.Process(new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(1)), t0.AddSeconds(1));
    Check("cooldown: first burst fires", first.Count == 1);

    engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0.AddSeconds(2)), t0.AddSeconds(2));
    var second = engine.Process(new NetEvent(4242, "10.0.0.5:41001", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(3)), t0.AddSeconds(3));
    Check("cooldown: duplicate burst for same pid is suppressed", second.Count == 0);

    // A different target is NOT on cooldown and still fires.
    engine.Process(new ProcessEvent(9999, 1, "init", "xmrig", "/tmp/xmrig2", "/tmp", 1000, "", t0.AddSeconds(4)), t0.AddSeconds(4));
    var other = engine.Process(new NetEvent(9999, "10.0.0.6:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(5)), t0.AddSeconds(5));
    Check("cooldown: different pid still fires", other.Count == 1 && other[0].RuleName == "tmp-dropper");
}

// C3: minMatches — one beacon hit is not enough, two within the window are.
{
    var engine = new BehaviorEngine(EngineOptions());
    var one = engine.Process(new NetEvent(111, "10.0.0.9:50000", "198.51.100.7", 7777, "SYN-SENT", t0), t0);
    Check("beacon: single hit does not fire (minMatches=2)", one.Count == 0);

    var two = engine.Process(new NetEvent(111, "10.0.0.9:50001", "198.51.100.7", 7777, "SYN-SENT", t0.AddSeconds(2)), t0.AddSeconds(2));
    Check("beacon: second hit within window fires", two.Count == 1 && two[0].RuleName == "beacon");
}

// C4: allowlist — a shell under an ignored path is invisible to the rule.
{
    var engine = new BehaviorEngine(EngineOptions());
    var ignored = engine.Process(new ProcessEvent(222, 1, "init", "bash", "/usr/local/bin/bash", "/root", 0, "bash -c id", t0), t0);
    Check("allowlist: shell under /usr/local/bin is ignored", ignored.Count == 0);

    var real = engine.Process(new ProcessEvent(223, 1, "init", "bash", "/bin/bash", "/root", 0, "bash -c id", t0.AddSeconds(1)), t0.AddSeconds(1));
    Check("allowlist: shell outside ignored paths fires", real.Count == 1 && real[0].RuleName == "shell-spawn");
}

// C5: parent-process correlation.
{
    var engine = new BehaviorEngine(EngineOptions());
    var fromCron = engine.Process(new ProcessEvent(333, 44, "cron", "bash", "/bin/bash", "/tmp", 1000, "bash job.sh", t0), t0);
    Check("parent: bash spawned by cron fires", fromCron.Count == 1 && fromCron[0].RuleName == "cron-child");

    var fromSshd = new BehaviorEngine(EngineOptions())
        .Process(new ProcessEvent(334, 45, "sshd", "bash", "/bin/bash", "/home/u", 1000, "bash", t0), t0);
    Check("parent: bash spawned by sshd does not fire cron-child", fromSshd.Count == 0);
}

// C6: uid selector.
{
    var engine = new BehaviorEngine(EngineOptions());
    var root = engine.Process(new ProcessEvent(555, 1, "init", "probe", "/usr/bin/probe", "/", 0, "probe", t0), t0);
    Check("uid: root event does not match uid=1000 rule", root.Count == 0);

    var user = engine.Process(new ProcessEvent(556, 1, "init", "probe", "/usr/bin/probe", "/", 1000, "probe", t0.AddSeconds(1)), t0.AddSeconds(1));
    Check("uid: uid=1000 event fires", user.Count == 1 && user[0].RuleName == "non-root-only");
}

// C7: benign traffic matches nothing (the 'benign ssh session' scenario).
{
    var engine = new BehaviorEngine(EngineOptions());
    var benign = new List<Alert>();
    benign.AddRange(engine.Process(new ProcessEvent(666, 1, "init", "sshd", "/usr/sbin/sshd", "/", 0, "sshd: user@pts", t0), t0));
    benign.AddRange(engine.Process(new NetEvent(666, "10.0.0.1:22", "192.0.2.44", 22, "ESTABLISHED", t0.AddSeconds(1)), t0.AddSeconds(1)));
    Check("benign: sshd + port-22 session fires no rule", benign.Count == 0);
}

// C8: events outside the window do not correlate.
{
    var engine = new BehaviorEngine(EngineOptions());
    engine.Process(new ProcessEvent(777, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0), t0);
    var late = engine.Process(new NetEvent(777, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(30)), t0.AddSeconds(30));
    Check("window: net event 30 s later (window=10 s) does not fire", late.Count == 0);
}

// ---------------------------------------------------------------------------
// Part D: ResponseService — dry-run gating and the kill path, with a fake
// killer standing in for libc kill(2) (Jailer's Tester pattern: drive the
// real service with fakes, assert on calls + captured logs).
// ---------------------------------------------------------------------------

var killer = new RecordingKiller();
var dryResponse = new ResponseService(killer, new SherrifOptions { DryRun = true });
var liveResponse = new ResponseService(killer, new SherrifOptions { DryRun = false });

var dryResult = await dryResponse.KillAsync(4242);
Check("response: dry-run kill returns success", dryResult);
Check("response: dry-run does not call the killer", killer.Calls.Count == 0);
Check("response: dry-run is logged", LastLogContains("[dry-run] Would kill pid 4242"));

var liveResult = await liveResponse.KillAsync(4243);
Check("response: live kill returns success", liveResult);
Check("response: live kill calls the killer once for the right pid",
    killer.Calls.Count == 1 && killer.Calls[0].Pid == 4243);
Check("response: kill uses the 2 s SIGTERM grace period",
    killer.Calls.Count == 1 && killer.Calls[0].GracePeriod == TimeSpan.FromSeconds(2));

killer.FailNext = true;
var failedResult = await liveResponse.KillAsync(4244);
Check("response: killer failure is reported", !failedResult);
Check("response: killer failure is logged", LastLogContains("Kill of pid 4244 failed"));

var alert = new Alert("tmp-dropper", Severity.Kill, "desc", DateTime.UtcNow, "detail");
await liveResponse.AlertAsync(alert);
Check("response: alert is logged with rule name", LastLogContains("ALERT rule=tmp-dropper"));

// ---------------------------------------------------------------------------
// Part E: HostService end-to-end — a scripted source drives the REAL engine +
// response pipeline (dry-run, so no syscall is attempted on this host).
// ---------------------------------------------------------------------------

var e2eOptions = new SherrifOptions
{
    PollIntervalMs = 250,
    DryRun = true,
    CooldownSeconds = 60,
    Rules = new List<BehaviorRule>
    {
        new()
        {
            Name = "tmp-dropper",
            Description = "Exec from /tmp that opens a network connection",
            Severity = Severity.Kill,
            Window = TimeSpan.FromSeconds(10),
            MinMatches = 2,
            Conditions = new List<Condition>
            {
                new() { Type = EventType.Process, Path = "^/tmp/" },
                new() { Type = EventType.Net }
            }
        }
    }
};

var scripted = new ScriptedEventSource(
    gapMs: 50,
    new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "/tmp/xmrig --donate", DateTime.UtcNow),
    new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow));

var e2eKiller = new RecordingKiller();
var e2eService = new HostService(
    Options.Create(e2eOptions),
    sources: new IEventSource[] { scripted },
    response: new ResponseService(e2eKiller, e2eOptions));

var e2eStartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
var e2eStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
await e2eService.StartAsync(e2eStartCts.Token);

// Let the scripted events flow through engine → dispatch (detached task).
await Task.Delay(400);

Check("e2e: alert was raised through the pipeline", LastLogContains("ALERT rule=tmp-dropper"));
Check("e2e: dry-run kill was dispatched for the scripted pid", LastLogContains("[dry-run] Would kill pid 4242"));
Check("e2e: no real kill was attempted", e2eKiller.Calls.Count == 0);

await e2eService.StopAsync(e2eStopCts.Token);
e2eService.Dispose();

// ---------------------------------------------------------------------------
Console.WriteLine();
if (failures == 0)
{
    Console.WriteLine("ALL TESTS PASSED");
    return 0;
}
Console.WriteLine($"{failures} TEST(S) FAILED");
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

/// <summary>Emits a canned event sequence when started, driving the real engine + response.</summary>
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
