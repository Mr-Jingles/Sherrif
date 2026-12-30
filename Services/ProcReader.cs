namespace Sherrif.Services;

/// <summary>
/// Small shared helpers for reading /proc entries. Both process sources
/// (the fanotify realtime source and the /proc poller) need the same
/// lookups, so they live here instead of being duplicated.
/// </summary>
internal static class ProcReader
{
    /// <summary>
    /// Reads the process's comm from <c>/proc/&lt;pid&gt;/comm</c>.
    /// Returns an empty string if the process is gone or unreadable.
    /// </summary>
    public static string ReadComm(int pid)
    {
        if (pid <= 0)
        {
            return string.Empty;
        }

        try
        {
            return File.ReadAllText($"/proc/{pid}/comm").Trim();
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }
}
