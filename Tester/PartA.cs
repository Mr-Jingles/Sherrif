using System.Text.Json;
using Sherrif;
using Sherrif.Models;

namespace Tester;

/// <summary>
/// Part A: configuration — source-generated (trim-safe) deserialization.
/// Returns the deserialized options so Part B can boot the service with them.
/// </summary>
internal static class PartA
{
    public static SherrifOptions? Run(TestContext ctx)
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, "sherrif.json");
        SherrifOptions? options = null;
        var deserialized = false;
        try
        {
            options = JsonSerializer.Deserialize(File.ReadAllText(configPath), SherrifJsonContext.Default.SherrifOptions);
            deserialized = options != null;
            // Point the JSONL sink at a temp file so the (Windows) test host never
            // writes to C:\var\log\sherrif\... (the shipped default).
            if (options != null) options.AlertLogPath = ctx.TempAlertLog;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  (deserialization failed: {ex.Message})");
        }

        ctx.Check("sherrif.json deserializes via SherrifJsonContext", deserialized);
        ctx.Check("pollIntervalMs > 0", options is { PollIntervalMs: > 0 });
        ctx.Check("dryRun defaults to true in shipped config", options?.DryRun == true);
        ctx.Check("at least one rule configured", options is { Rules.Count: > 0 });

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
        ctx.Check("options.Validate() passes", validationOk);

        return options;
    }
}
