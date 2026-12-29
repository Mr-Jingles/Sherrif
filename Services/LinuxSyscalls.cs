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

    // inotify event masks (linux/inotify.h). Only the bits we emit are named;
    // the full mask is still carried through so callers can inspect it.
    public const uint IN_ACCESS = 0x00000001;
    public const uint IN_MODIFY = 0x00000002;
    public const uint IN_ATTRIB = 0x00000004;
    public const uint IN_CLOSE_WRITE = 0x00000008;
    public const uint IN_CLOSE_NOWRITE = 0x00000010;
    public const uint IN_OPEN = 0x00000020;
    public const uint IN_MOVED_FROM = 0x00000040;
    public const uint IN_MOVED_TO = 0x00000080;
    public const uint IN_CREATE = 0x00000100;
    public const uint IN_DELETE = 0x00000200;
    public const uint IN_DELETE_SELF = 0x00000400;
    public const uint IN_MOVE_SELF = 0x00000800;
    public const uint IN_UNMOUNT = 0x00002000;
    public const uint IN_Q_OVERFLOW = 0x00004000;
    public const uint IN_IGNORED = 0x00008000;

    /// <summary>inotify_init1(2) flag: non-blocking fd (we poll with a timeout, so we don't need it, but it's harmless).</summary>
    public const int IN_NONBLOCK = 0x00000800;

    /// <summary>Fixed size of struct inotify_event (wd + mask + cookie + len), before the variable-length name.</summary>
    public const int INOTIFY_EVENT_SIZE = 16;

    /// <summary>poll(2) event: normal data may be read (same value as POLLIN).</summary>
    public const short POLLRDNORM = 0x0001;

    // fanotify (linux/fanotify.h). FAN_EVENT_ON_CHILD requires kernel >= 4.9 and
    // CAP_SYS_ADMIN; the probe in FanotifyProcessSource treats EPERM/EACCES/
    // EINVAL/ENOSYS as "not supported" and falls back to polling.
    /// <summary>fanotify_init(2) class: classic events (one struct fanotify_event per event).</summary>
    public const int FAN_CLASSIC = 0;

    /// <summary>fanotify_mark(2) flag: add the mark.</summary>
    public const uint FAN_MARK_ADD = 0x00000001;

    /// <summary>fanotify_mark(2) flag: mark the mount point (required for FAN_EVENT_ON_CHILD; without it the mark is added but no child events are delivered).</summary>
    public const uint FAN_MARK_MOUNT = 0x00000010;

    public const uint FAN_OPEN_EXEC = 0x00001000;

    /// <summary>fanotify mask: report every child process spawned under the marked path (the child PID is in the event).</summary>
    public const ulong FAN_EVENT_ON_CHILD = 0x08000000;

    /// <summary>fanotify mask: the kernel dropped events (queue overflow) — trigger a full rescan.</summary>
    public const ulong FAN_Q_OVERFLOW = 0x00004000;

    /// <summary>Fixed size of struct fanotify_event (ino + mask + flags + pid).</summary>
    public const int FANOTIFY_EVENT_SIZE = 24;

    /// <summary>open(2) flag: read-only. fanotify_init(2) requires a valid open mode in its second argument (kernel >= 5.8 / glibc >= 2.32); O_RDONLY is the conventional choice.</summary>
    public const int O_RDONLY = 0;

    /// <summary>libc __errno_location(3): returns a pointer to the thread-local errno.</summary>
    [LibraryImport("libc", EntryPoint = "__errno_location")]
    public static partial nint ErrnoLocation();

    /// <summary>The current thread's errno. Only meaningful immediately after a failed libc call.</summary>
    public static int Errno => Marshal.ReadInt32(ErrnoLocation());

    /// <summary>Human-readable name for common errno values (falls back to the number).</summary>
    public static string ErrnoName(int e) => e switch
    {
        1 => "EPERM",
        2 => "ENOENT",
        13 => "EACCES",
        24 => "EMFILE",
        28 => "ENOSPC",
        30 => "EROFS",
        40 => "ELOOP",
        _ => e.ToString()
    };

    /// <summary>libc kill(2): send signal <paramref name="sig"/> to process <paramref name="pid"/>. Returns 0 on success, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "kill", StringMarshalling = StringMarshalling.Utf8)]
    public static partial int Kill(int pid, int sig);

    /// <summary>
    /// libc kill(2) with signal 0: a pure existence check. No signal is
    /// delivered; the call only succeeds if the caller may signal <paramref
    /// name="pid"/> (i.e. the process exists and we have permission). Returns
    /// 0 if the process is alive, -1 (ESRCH) if it has exited. Used to
    /// implement a wait-for-exit with timeout (report: "no kill timeout").
    /// </summary>
    public static bool IsAlive(int pid) => Kill(pid, 0) == 0;

    /// <summary>inotify_init1(2): create an inotify instance. Returns a file descriptor, or -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "inotify_init1")]
    public static partial int InotifyInit1(int flags);

    /// <summary>inotify_add_watch(2): watch <paramref name="path"/> for <paramref name="mask"/> events. Returns a watch descriptor, or -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "inotify_add_watch", StringMarshalling = StringMarshalling.Utf8)]
    public static partial int InotifyAddWatch(int fd, string path, uint mask);

    /// <summary>inotify_rm_watch(2): remove watch <paramref name="wd"/>. Returns 0 on success, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "inotify_rm_watch")]
    public static partial int InotifyRmWatch(int fd, int wd);

    /// <summary>
    /// fanotify_init(2): create a fanotify instance. Returns a file descriptor,
    /// or -1 on error. Requires CAP_SYS_ADMIN (or an unprivileged instance);
    /// on failure the caller treats it as "realtime detection unavailable".
    ///
    /// NOTE: since kernel 5.8 / glibc 2.32 the syscall takes TWO arguments —
    /// <c>int fanotify_init(int flags, int event_f_flags)</c>. The second
    /// argument is the open mode for the event file (O_RDONLY is conventional).
    /// Declaring only one argument leaves RDX with garbage, which the kernel
    /// reads as <c>event_f_flags</c> → EINVAL → -1.
    /// </summary>
    [LibraryImport("libc", EntryPoint = "fanotify_init")]
    public static partial int FanotifyInit(int flags, int eventFFlags);

    /// <summary>
    /// fanotify_mark(2): add/remove a mark on <paramref name="path"/> (or the
    /// whole filesystem when <paramref name="pid"/> is AT_FDCWD-equivalent 0
    /// and path is "/"). Returns 0 on success, -1 on error.
    ///
    /// NOTE: the C signature is
    /// <c>int fanotify_mark(int fd, unsigned int flags, __u64 mask, pid_t pid, const char *pathname)</c>.
    /// <paramref name="mask"/> is a 64-bit value (<c>__u64</c>). On x86-64 it is
    /// passed in RDX; declaring it as a 32-bit <c>uint</c> leaves the upper 32
    /// bits of RDX as garbage, which the kernel reads as invalid mask bits →
    /// EINVAL (-1). It must be <c>ulong</c>.
    /// </summary>
    [LibraryImport("libc", EntryPoint = "fanotify_mark", StringMarshalling = StringMarshalling.Utf8)]
    public static partial int FanotifyMark(int fd, uint flags, ulong mask, int pid, string path);

    /// <summary>read(2): read up to <paramref name="count"/> bytes from <paramref name="fd"/> into <paramref name="buf"/>. Returns byte count, 0 on EOF, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "read")]
    public static unsafe partial int Read(int fd, byte* buf, nint count);

    /// <summary>close(2): close file descriptor <paramref name="fd"/>. Returns 0 on success, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "close")]
    public static partial int Close(int fd);

    /// <summary>poll(2): wait for file descriptors to become ready. Returns the number of ready fds, 0 on timeout, -1 on error.</summary>
    [LibraryImport("libc", EntryPoint = "poll")]
    public static unsafe partial int Poll(PollFd* fds, nint nfds, int timeout);
}

/// <summary>
/// Mirrors libc's <c>struct pollfd</c> (fd + events + revents). Used with
/// <see cref="LinuxSyscalls.Poll"/> to wait for the inotify fd to become
/// readable without blocking indefinitely (so shutdown stays responsive).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct PollFd
{
    public int Fd;
    public short Events;
    public short Revents;
}
