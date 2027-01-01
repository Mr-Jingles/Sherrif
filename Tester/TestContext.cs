using Sherrif;
using Sherrif.Models;

namespace Tester;

/// <summary>
/// Shared state for the test parts: captured service logs, the Check()
/// assertion helper, and the temp alert-log path every SherrifOptions
/// instance is pointed at. The parts run sequentially on the main thread
/// and share this single instance (see Program.cs).
/// </summary>
internal sealed class TestContext
{
    private readonly List<string> _capturedLogs = new();
    private readonly object _logLock = new();

    public int Failures { get; private set; }

    /// <summary>
    /// The JSONL alert sink (Phase 5) appends to options.AlertLogPath. On this
    /// (Windows) test host the default /var/log/sherrif/alerts.jsonl would resolve
    /// to an unwanted C:\var\... path, so every SherrifOptions instance in the
    /// Tester is pointed at a temp file instead. The dedicated sink check (Part K)
    /// uses its own temp path and asserts on the written JSON line.
    /// </summary>
    public string TempAlertLog { get; } =
        Path.Combine(Path.GetTempPath(), $"sherrif-tester-alerts-{Guid.NewGuid():N}.jsonl");

    public TestContext()
    {
        // Route service log output into a list instead of the console (also lets us assert on it).
        Log.DefaultSink = line => { lock (_logLock) { _capturedLogs.Add(line); } };
    }

    public bool LastLogContains(string fragment)
    {
        lock (_logLock)
        {
            for (var i = _capturedLogs.Count - 1; i >= 0; i--)
            {
                if (_capturedLogs[i].Contains(fragment, StringComparison.Ordinal)) return true;
            }
        }
        return false;
    }

    public int CountLogsContaining(string fragment)
    {
        lock (_logLock)
        {
            var count = 0;
            foreach (var line in _capturedLogs)
            {
                if (line.Contains(fragment, StringComparison.Ordinal)) count++;
            }
            return count;
        }
    }

    public void Check(string name, bool condition)
    {
        Console.WriteLine($"{(condition ? "PASS" : "FAIL")}  {name}");
        if (!condition) Failures++;
    }

    public SherrifOptions TestOptions(Action<SherrifOptions>? mutate = null)
    {
        var o = new SherrifOptions { AlertLogPath = TempAlertLog };
        mutate?.Invoke(o);
        return o;
    }
}
