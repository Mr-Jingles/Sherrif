using System.Text.Json;
using Sherrif;
using Sherrif.Interfaces;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part K: JSONL alert sink (Phase 5) — AlertAsync appends one JSON line per
/// alert to options.AlertLogPath. Verified in isolation with a fresh file so we
/// can assert on the exact bytes written (the shared temp file above is used by
/// the other parts and would carry their alerts too).
/// </summary>
internal static class PartK
{
    public static async Task RunAsync(TestContext ctx)
    {
        var sinkPath = Path.Combine(Path.GetTempPath(), $"sherrif-tester-sink-{Guid.NewGuid():N}.jsonl");
        var sinkOptions = ctx.TestOptions(o => o.AlertLogPath = sinkPath);
        var sinkResponse = new ResponseService(new RecordingKiller(), new RecordingCommandRunner(), sinkOptions);

        var sinkAlert = new Alert("tmp-dropper", Severity.Kill, "A dropper ran from /tmp", DateTime.UtcNow, "pid=4242 path=/tmp/xmrig");
        await sinkResponse.AlertAsync(sinkAlert);

        var sinkLines = File.Exists(sinkPath) ? File.ReadAllLines(sinkPath) : Array.Empty<string>();
        ctx.Check("sink: alert appended exactly one JSON line", sinkLines.Length == 1);

        bool sinkParsedOk = false;
        string? sinkRule = null;
        string? sinkSeverity = null;
        string? sinkDetail = null;
        if (sinkLines.Length == 1)
        {
            try
            {
                using var doc = JsonDocument.Parse(sinkLines[0]);
                var root = doc.RootElement;
                sinkRule = root.TryGetProperty("ruleName", out var rn) ? rn.GetString() : null;
                sinkSeverity = root.TryGetProperty("severity", out var sv) ? sv.GetString() : null;
                sinkDetail = root.TryGetProperty("detail", out var dt) ? dt.GetString() : null;
                sinkParsedOk = sinkRule == "tmp-dropper" && sinkSeverity == "Kill" && sinkDetail == "pid=4242 path=/tmp/xmrig";
            }
            catch
            {
                sinkParsedOk = false;
            }
        }
        ctx.Check("sink: JSON line carries ruleName/severity(string)/detail", sinkParsedOk);

        // A second alert appends a second line (append, not overwrite).
        await sinkResponse.AlertAsync(new Alert("beacon", Severity.NetBlock, "Beacon", DateTime.UtcNow, "ip=203.0.113.9"));
        var sinkLines2 = File.Exists(sinkPath) ? File.ReadAllLines(sinkPath) : Array.Empty<string>();
        ctx.Check("sink: second alert appends (two lines total)", sinkLines2.Length == 2);

        // A sink write failure is logged and swallowed — AlertAsync still succeeds and
        // the console line is still emitted (an alert is never lost to a sink problem).
        // We force a genuine write failure cross-platform by pointing the path at an
        // existing directory (File.AppendAllText to a directory throws IOException).
        var badSinkDir = Path.Combine(Path.GetTempPath(), $"sherrif-tester-bad-{Guid.NewGuid():N}");
        Directory.CreateDirectory(badSinkDir);
        var badSinkOptions = ctx.TestOptions(o => o.AlertLogPath = badSinkDir);
        var badSinkResponse = new ResponseService(new RecordingKiller(), new RecordingCommandRunner(), badSinkOptions);
        var badSinkOk = true;
        try
        {
            await badSinkResponse.AlertAsync(new Alert("x", Severity.Alert, "d", DateTime.UtcNow, "detail"));
        }
        catch (Exception ex)
        {
            badSinkOk = false;
            Console.WriteLine($"  (sink failure threw: {ex.Message})");
        }
        ctx.Check("sink: write failure is swallowed (AlertAsync does not throw)", badSinkOk);
        ctx.Check("sink: write failure is logged", ctx.LastLogContains("Alert JSONL sink write"));

        // Rotation (report fix #2): once the live file reaches alertLogMaxBytes it is
        // renamed to .1 (older generations shift up), and anything beyond
        // alertLogMaxFiles is dropped. Alerts are never lost: the line that triggered
        // the rotation is appended to the fresh live file.
        var rotPath = Path.Combine(Path.GetTempPath(), $"sherrif-tester-rot-{Guid.NewGuid():N}.jsonl");
        var rotOptions = ctx.TestOptions(o =>
        {
            o.AlertLogPath = rotPath;
            // Each JSON line is ~130 bytes; 500 comfortably holds two lines so the
            // live file can accumulate before rotating (a max smaller than two lines
            // would rotate on every append and leave no live file).
            o.AlertLogMaxBytes = 500;
            o.AlertLogMaxFiles = 3;
        });
        var rotResponse = new ResponseService(new RecordingKiller(), new RecordingCommandRunner(), rotOptions);

        for (var i = 0; i < 6; i++)
        {
            await rotResponse.AlertAsync(new Alert("rot", Severity.Alert, "rotation", DateTime.UtcNow, $"alert number {i}"));
        }

        var rotLive = File.Exists(rotPath) ? new FileInfo(rotPath).Length : -1;
        ctx.Check("rotation: live file exists and stayed under the max size", rotLive >= 0 && rotLive <= 500);
        ctx.Check("rotation: first rotated generation exists", File.Exists($"{rotPath}.1"));
        ctx.Check("rotation: no generation beyond alertLogMaxFiles", !File.Exists($"{rotPath}.3"));
        var rotTotalLines = 0;
        for (var f = 0; f <= 2; f++)
        {
            var p = f == 0 ? rotPath : $"{rotPath}.{f}";
            if (File.Exists(p)) rotTotalLines += File.ReadAllLines(p).Length;
        }
        ctx.Check("rotation: no alert lines lost across rotations", rotTotalLines == 6);
    }
}
