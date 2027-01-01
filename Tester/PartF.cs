using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part F: scenario 2 — cron write → Quarantine. A scripted FileEvent (a cron
/// file being created) drives the REAL engine + response pipeline. The rule
/// fires with severity Quarantine; the response moves the file under the
/// quarantine dir and chmod 000s it. A fake runner records the mv/chmod so no
/// real file is touched on this host.
/// </summary>
internal static class PartF
{
    public static async Task RunAsync(TestContext ctx)
    {
        var s2Options = new SherrifOptions
        {
            PollIntervalMs = 250,
            DryRun = false, // dispatch for real (through the fake runner)
            CooldownSeconds = 60,
            QuarantineDir = "/var/lib/sherrif/quarantine",
            AlertLogPath = ctx.TempAlertLog,
            Rules = new List<BehaviorRule>
            {
                new()
                {
                    Name = "cron-persistence",
                    Description = "A cron file created or modified is a persistence attempt.",
                    Severity = Severity.Quarantine,
                    Window = TimeSpan.FromSeconds(30),
                    MinMatches = 1,
                    Conditions = new List<Condition>
                    {
                        new() { Type = EventType.File, Path = "^/etc/cron" }
                    }
                }
            }
        };

        var s2Source = new ScriptedEventSource(
            gapMs: 50,
            new FileEvent("/etc/cron.d/evil", "CREATE", null, 0));

        var s2Killer = new RecordingKiller();
        var s2Runner = new RecordingCommandRunner();
        var s2Service = new HostService(
            Options.Create(s2Options),
            sources: new IEventSource[] { s2Source },
            response: new ResponseService(s2Killer, s2Runner, s2Options));

        var s2StartCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var s2StopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await s2Service.StartAsync(s2StartCts.Token);

        // Let the scripted event flow through engine → dispatch (detached task).
        await Task.Delay(400);

        ctx.Check("scenario2: alert was raised through the pipeline", ctx.LastLogContains("ALERT rule=cron-persistence"));
        ctx.Check("scenario2: quarantine was dispatched (mv recorded)",
            s2Runner.Invocations.Any(i => i.FileName == "mv" && i.Args.Count == 2 && i.Args[0] == "/etc/cron.d/evil"));
        ctx.Check("scenario2: quarantined copy is chmod 000'd",
            s2Runner.Invocations.Any(i => i.FileName == "chmod" && i.Args.Count == 2 && i.Args[0] == "000"));
        ctx.Check("scenario2: no kill was attempted", s2Killer.Calls.Count == 0);

        await s2Service.StopAsync(s2StopCts.Token);
        s2Service.Dispose();
    }
}
