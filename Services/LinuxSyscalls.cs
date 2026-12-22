using System.Runtime.InteropServices;

namespace Sherrif.Services;

/// <summary>
/// P/Invoke into libc (always present on Linux). Uses the source-generated
/// <see cref="LibraryImport"/> attribute, which is trim-safe and AOT-safe —
/// no reflection, no DllImport marshalling tables the trimmer would strip.
///
/// On non-Linux platforms the calls throw <see cref="DllNotFoundException"/>;
/// callers treat that as "not supported" and fall back to dry-run logging.
/// </summary>
public static partial class LinuxSyscalls
{
    public const int SIGTERM = 15;
    public const int SIGKILL = 9;

    /// <summary>libc kill(2): send signal <paramref name="sig"/> to process <paramref name="pid"/>. Returns 0 on success, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "kill", StringMarshalling = StringMarshalling.Utf8)]
    public static partial int Kill(int pid, int sig);
}
