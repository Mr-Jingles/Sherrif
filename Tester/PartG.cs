using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part G: scenario 3 — beacon → NetBlock. A scripted burst of SYN-SENT
/// connections to a non-standard port drives the REAL engine + response
/// pipeline. The rule fires with severity NetBlock; the response inserts an
/// iptables DROP rule. A fake runner records the exact iptables invocation so
/// no real firewall is touched on this host.
/// </summary>
internal static class PartG
{
    /// <summary>Shared by Part G and Part H (the cooldown scenario).</summary>
    public static SherrifOptions BeaconOptions(TestContext ctx, bool dryRun) => new()
    {
        PollIntervalMs = 250,
        DryRun = dryRun,
        CooldownSeconds = 60,
        AlertLogPath = ctx.TempAlertLog,
        Rules = new List<BehaviorRule>
        {
            new()
            {
                Name = "beacon",
                Description = "Repeated outbound connections to a non-standard port.",
                Severity = Severity.NetBlock,
                Window = TimeSpan.FromSeconds(30),
                MinMatches = 2,
                Conditions = new List<Condition>
                {
                    new() { Type = EventType.Net, RemotePort = "7777" }
                }
            }
        }
    };

    public static async Task RunAsync(TestContext ctx)
    {
        var s3Options = BeaconOptions(ctx, dryRun: false);
        var s3Source = new ScriptedEventSource(
            gapMs: 50,
            new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow),
            new NetEvent(4242, "10.0.0.5:41001", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow));

        var s3Killer = new RecordingKiller();
        var s3Runner = new RecordingCommandRunner();
        var s3Service = new HostService(
            Options.Create(s3Options),
            sources: new IEventSource[] { s3Source },
            response: new ResponseService(s3Killer, s3Runner, s3Options));

        var s3StartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var s3StopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await s3Service.StartAsync(s3StartCts.Token);

        // Let the scripted events flow through engine → dispatch (detached task).
        await Task.Delay(400);

        ctx.Check("scenario3: alert was raised through the pipeline", ctx.LastLogContains("ALERT rule=beacon"));
        ctx.Check("scenario3: netblock was dispatched (iptables -I OUTPUT recorded)",
            s3Runner.Invocations.Any(i => i.FileName == "iptables" &&
                i.Args.Count == 10 &&
                i.Args[0] == "-I" && i.Args[1] == "OUTPUT" &&
                i.Args[2] == "-d" && i.Args[3] == "203.0.113.9" &&
                i.Args[4] == "-m" && i.Args[5] == "comment" &&
                i.Args[6] == "--comment" && i.Args[7] == "sherrif:203.0.113.9" &&
                i.Args[8] == "-j" && i.Args[9] == "DROP"));
        ctx.Check("scenario3: no kill was attempted", s3Killer.Calls.Count == 0);

        await s3Service.StopAsync(s3StopCts.Token);
        s3Service.Dispose();

        // Scenario 3, dry-run variant: the alert is logged, the action is logged
        // instead of executed, and the runner is never called.
        var s3DryOptions = BeaconOptions(ctx, dryRun: true);
        var s3DrySource = new ScriptedEventSource(
            gapMs: 50,
            new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow),
            new NetEvent(4242, "10.0.0.5:41001", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow));

        var s3DryKiller = new RecordingKiller();
        var s3DryRunner = new RecordingCommandRunner();
        var s3DryService = new HostService(
            Options.Create(s3DryOptions),
            sources: new IEventSource[] { s3DrySource },
            response: new ResponseService(s3DryKiller, s3DryRunner, s3DryOptions));

        var s3DryStartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var s3DryStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await s3DryService.StartAsync(s3DryStartCts.Token);

        await Task.Delay(400);

        ctx.Check("scenario3-dry: alert was raised through the pipeline", ctx.LastLogContains("ALERT rule=beacon"));
        ctx.Check("scenario3-dry: netblock was logged instead of executed", ctx.LastLogContains("[dry-run] Would netblock 203.0.113.9"));
        ctx.Check("scenario3-dry: no iptables invocation was made", s3DryRunner.Invocations.Count == 0);
        ctx.Check("scenario3-dry: no kill was attempted", s3DryKiller.Calls.Count == 0);

        await s3DryService.StopAsync(s3DryStopCts.Token);
        s3DryService.Dispose();
    }
}
