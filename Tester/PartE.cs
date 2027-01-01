using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part E: HostService end-to-end — a scripted source drives the REAL engine +
/// response pipeline (dry-run, so no syscall is attempted on this host).
/// </summary>
internal static class PartE
{
    public static async Task RunAsync(TestContext ctx)
    {
        var e2eOptions = new SherrifOptions
        {
            PollIntervalMs = 250,
            DryRun = true,
            CooldownSeconds = 60,
            AlertLogPath = ctx.TempAlertLog,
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
        var e2eRunner = new RecordingCommandRunner();
        var e2eService = new HostService(
            Options.Create(e2eOptions),
            sources: new IEventSource[] { scripted },
            response: new ResponseService(e2eKiller, e2eRunner, e2eOptions));

        var e2eStartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var e2eStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await e2eService.StartAsync(e2eStartCts.Token);

        // Let the scripted events flow through engine → dispatch (detached task).
        await Task.Delay(400);

        ctx.Check("e2e: alert was raised through the pipeline", ctx.LastLogContains("ALERT rule=tmp-dropper"));
        ctx.Check("e2e: dry-run kill was dispatched for the scripted pid", ctx.LastLogContains("[dry-run] Would kill pid 4242"));
        ctx.Check("e2e: no real kill was attempted", e2eKiller.Calls.Count == 0);

        await e2eService.StopAsync(e2eStopCts.Token);
        e2eService.Dispose();

        // Phase 7: the FanotifyProcessSource can be constructed and started/stopped
        // without crashing. On this (Windows) test host the probe fails (DllNotFound
        // Exception), so the source logs "polling only" and stays idle — the /proc
        // poller remains the failsafe. This verifies the source's graceful-degradation
        // path end-to-end.
        {
            var fanotifyService = new FanotifyProcessService(e2eOptions, new KnownPidTracker());
            var fanotifyStartCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var fanotifyStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var fanotifyStarted = false;
            try
            {
                await fanotifyService.StartAsync(fanotifyStartCts.Token);
                fanotifyStarted = true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  (FanotifyProcessSource.StartAsync threw: {ex.Message})");
            }
            ctx.Check("fanotify: source starts without crashing on non-Linux", fanotifyStarted);

            var fanotifyStopped = false;
            try
            {
                await fanotifyService.StopAsync(fanotifyStopCts.Token);
                fanotifyStopped = true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  (FanotifyProcessSource.StopAsync threw: {ex.Message})");
            }
            ctx.Check("fanotify: source stops without crashing on non-Linux", fanotifyStopped);
        }
    }
}
