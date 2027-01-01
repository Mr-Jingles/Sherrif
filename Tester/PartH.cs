using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part H: scenario 4 — cooldown end-to-end. Two identical beacon bursts for
/// the same remote endpoint within the cooldown window: the first fires and
/// is netblocked, the second is suppressed (no second alert, no second
/// iptables insert).
/// </summary>
internal static class PartH
{
    public static async Task RunAsync(TestContext ctx)
    {
        var s4Options = PartG.BeaconOptions(ctx, dryRun: false);
        var s4Source = new ScriptedEventSource(
            gapMs: 50,
            new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow),
            new NetEvent(4242, "10.0.0.5:41001", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow),
            new NetEvent(4242, "10.0.0.5:41002", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow),
            new NetEvent(4242, "10.0.0.5:41003", "203.0.113.9", 7777, "SYN-SENT", DateTime.UtcNow));

        var s4Killer = new RecordingKiller();
        var s4Runner = new RecordingCommandRunner();
        var s4Service = new HostService(
            Options.Create(s4Options),
            sources: new IEventSource[] { s4Source },
            response: new ResponseService(s4Killer, s4Runner, s4Options));

        var s4StartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var s4StopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var s4AlertsBefore = ctx.CountLogsContaining("ALERT rule=beacon"); // Part G already logged some
        await s4Service.StartAsync(s4StartCts.Token);

        await Task.Delay(400);

        ctx.Check("scenario4: first burst fired exactly once", ctx.CountLogsContaining("ALERT rule=beacon") == s4AlertsBefore + 1);
        ctx.Check("scenario4: second burst within cooldown was suppressed (one iptables insert)",
            s4Runner.Invocations.Count(i => i.FileName == "iptables" && i.Args.Count > 0 && i.Args[0] == "-I") == 1);
        ctx.Check("scenario4: no rule was removed", s4Runner.Invocations.All(i => i.Args.Count == 0 || i.Args[0] != "-D"));
        ctx.Check("scenario4: no kill was attempted", s4Killer.Calls.Count == 0);

        await s4Service.StopAsync(s4StopCts.Token);
        s4Service.Dispose();
    }
}
