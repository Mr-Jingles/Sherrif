using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part D: ResponseService — dry-run gating and the kill path, with a fake
/// killer standing in for libc kill(2). Drive the real service with fakes,
/// assert on calls + captured logs.
/// </summary>
internal static class PartD
{
    public static async Task RunAsync(TestContext ctx)
    {
        var killer = new RecordingKiller();
        var runner = new RecordingCommandRunner();
        var dryResponse = new ResponseService(killer, runner, new SherrifOptions { DryRun = true, AlertLogPath = ctx.TempAlertLog });
        var liveResponse = new ResponseService(killer, runner, new SherrifOptions { DryRun = false, AlertLogPath = ctx.TempAlertLog });

        var dryResult = await dryResponse.KillAsync(4242);
        ctx.Check("response: dry-run kill returns success", dryResult);
        ctx.Check("response: dry-run does not call the killer", killer.Calls.Count == 0);
        ctx.Check("response: dry-run is logged", ctx.LastLogContains("[dry-run] Would kill pid 4242"));

        var liveResult = await liveResponse.KillAsync(4243);
        ctx.Check("response: live kill returns success", liveResult);
        ctx.Check("response: live kill calls the killer once for the right pid",
            killer.Calls.Count == 1 && killer.Calls[0].Pid == 4243);
        ctx.Check("response: kill uses the 2 s SIGTERM grace period",
            killer.Calls.Count == 1 && killer.Calls[0].GracePeriod == TimeSpan.FromSeconds(2));

        killer.FailNext = true;
        var failedResult = await liveResponse.KillAsync(4244);
        ctx.Check("response: killer failure is reported", !failedResult);
        ctx.Check("response: killer failure is logged", ctx.LastLogContains("Kill of pid 4244 failed"));

        var alert = new Alert("tmp-dropper", Severity.Kill, "desc", DateTime.UtcNow, "detail");
        await liveResponse.AlertAsync(alert);
        ctx.Check("response: alert is logged with rule name", ctx.LastLogContains("ALERT rule=tmp-dropper"));

        // Quarantine — dry-run logs instead of executing (no mv/chmod attempted).
        var qRunner = new RecordingCommandRunner();
        var qDry = new ResponseService(killer, qRunner, new SherrifOptions { DryRun = true, QuarantineDir = "/var/lib/sherrif/quarantine", AlertLogPath = ctx.TempAlertLog });
        var qDryResult = await qDry.QuarantineAsync("/etc/cron.d/evil");
        ctx.Check("quarantine: dry-run returns success", qDryResult);
        ctx.Check("quarantine: dry-run does not call the runner", qRunner.Invocations.Count == 0);
        ctx.Check("quarantine: dry-run is logged", ctx.LastLogContains("[dry-run] Would quarantine /etc/cron.d/evil"));

        // Quarantine — live path moves the file under quarantineDir/<timestamp>/ and chmod 000s it.
        // (Path separators are normalized so the assertions hold on both Linux and Windows.)
        var qLiveRunner = new RecordingCommandRunner();
        var qLive = new ResponseService(killer, qLiveRunner, new SherrifOptions { DryRun = false, QuarantineDir = "/var/lib/sherrif/quarantine", AlertLogPath = ctx.TempAlertLog });
        var qLiveResult = await qLive.QuarantineAsync("/etc/cron.d/evil");
        ctx.Check("quarantine: live returns success", qLiveResult);
        ctx.Check("quarantine: live runs mv then chmod (2 invocations)", qLiveRunner.Invocations.Count == 2);

        string Norm(string p) => p.Replace('\\', '/');
        ctx.Check("quarantine: mv moves the file into the quarantine dir",
            qLiveRunner.Invocations.Count >= 1 &&
            qLiveRunner.Invocations[0].FileName == "mv" &&
            qLiveRunner.Invocations[0].Args.Count == 2 &&
            Norm(qLiveRunner.Invocations[0].Args[0]) == "/etc/cron.d/evil" &&
            Norm(qLiveRunner.Invocations[0].Args[1]).StartsWith("/var/lib/sherrif/quarantine/") &&
            Norm(qLiveRunner.Invocations[0].Args[1]).EndsWith("/evil"));
        ctx.Check("quarantine: chmod 000 is applied to the quarantined copy",
            qLiveRunner.Invocations.Count >= 2 &&
            qLiveRunner.Invocations[1].FileName == "chmod" &&
            qLiveRunner.Invocations[1].Args.Count == 2 &&
            qLiveRunner.Invocations[1].Args[0] == "000" &&
            Norm(qLiveRunner.Invocations[1].Args[1]).EndsWith("/evil"));
    }
}
