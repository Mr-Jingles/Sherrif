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
Console.WriteLine();
if (failures == 0)
{
    Console.WriteLine("ALL TESTS PASSED");
    return 0;
}
Console.WriteLine($"{failures} TEST(S) FAILED");
return 1;
