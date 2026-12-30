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

    /// <summary>
    /// Reads the process's real uid from the <c>Uid:</c> line of
    /// <c>/proc/&lt;pid&gt;/status</c>. Returns null if the process is gone
    /// or the line is unreadable.
    /// </summary>
    public static int? ReadUid(int pid)
    {
        if (pid <= 0)
        {
            return null;
        }

        try
        {
            foreach (var line in File.ReadLines($"/proc/{pid}/status"))
            {
                if (!line.StartsWith("Uid:", StringComparison.Ordinal))
                {
                    continue;
                }

                // Format: "Uid:\t<real>\t<effective>\t<saved>\t<fs>"
                var fields = line.Split('\t');
                if (fields.Length > 1 && int.TryParse(fields[1].Trim(), out var uid))
                {
                    return uid;
                }
            }
        }
        catch (Exception)
        {
            // process gone or unreadable
        }

        return null;
    }

    /// <summary>Enumerates the files in a directory, returning an empty list on any error.</summary>
    public static IEnumerable<string> SafeEnumerate(string path)
    {
        try
        {
            return Directory.EnumerateFiles(path);
        }
        catch (Exception)
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>Reads a symlink's target, returning an empty string if it is gone or unreadable.</summary>
    public static string ReadLinkTarget(string linkPath)
    {
        try
        {
            return new FileInfo(linkPath).LinkTarget ?? string.Empty;
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }
}
