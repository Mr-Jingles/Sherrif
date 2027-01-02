# Sherrif — Copilot Instructions

## What this project is

A small, single-binary .NET 10 behavior-based anti-malware service for Linux: it watches what processes *do* — where they run from, what they spawn, what they touch on disk, where they connect to — and correlates those behaviors against rules you define. When a rule fires it takes a response: kill the process, quarantine the file, or block the network. One trimmed, self-contained binary that runs as a systemd service on Linux and depends on nothing but `libc` (for `kill(2)`, `inotify`, and `fanotify`), `mv`/`chmod` (for the quarantine action), and `iptables`/`ip6tables` (for the network-block action). No eBPF toolchain, no agent framework, no signature database, no configuration sprawl — keep it that way.

## Architecture

- **Rules** are defined in a single JSON file (`sherrif.json`) next to the executable: each rule has `name`, `description`, `severity` (`Alert` | `Kill` | `Quarantine` | `NetBlock`), `conditions` (a list — **all** must be satisfied, AND), `window` (a .NET `TimeSpan` correlation window), `minMatches` (minimum satisfying events in the window), and `ignorePaths` (an allowlist of paths invisible to the rule).
- **Program.cs** loads `sherrif.json` from `AppContext.BaseDirectory` using a source-generated JSON serializer (`SherrifJsonContext`) — reflection-based configuration binding is deliberately avoided because the trimmer silently breaks it.
- **Event sources** implement `IEventSource` (`StartAsync`/`StopAsync` + an `EventEmitted` event) and are dependency-free:
  - `ProcessMonitorService` polls `/proc` every `pollIntervalMs` (default 250 ms) and emits a `ProcessEvent` for each newly observed PID (name, path, parent, uid, args), tracking the process tree in memory for correlation.
  - `FanotifyProcessService` (Phase 7) uses `fanotify` `FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD` (libc P/Invoke via `LinuxSyscalls`) to detect child processes in realtime — the kernel reports each spawn the moment it happens. It probes capability at startup (`fanotify_init`, then `fanotify_mark` on every mount point read from `/proc/mounts`, so it works on filesystems with multiple mounts); on `FAN_Q_OVERFLOW` it re-adds the marks; on failure (non-Linux host, missing `CAP_SYS_ADMIN`) it logs "polling only" and stays idle, leaving the `/proc` poller as the failsafe. Both process sources share an `IPidTracker` (`KnownPidTracker`) so a PID is emitted exactly once regardless of which source sees it first.
  - `FileWatchService` uses `inotify` (libc P/Invoke via `LinuxSyscalls`) on the configured `watchPaths` (missing paths are skipped quietly) and emits a `FileEvent` for CREATE/MODIFY/ATTRIB/MOVED_TO; its read loop is `poll(2)`-based (500 ms timeout) so shutdown stays responsive; on `IN_Q_OVERFLOW` it re-scans the watched dirs.
  - `NetworkMonitorService` polls `/proc/net/tcp{,6}` every `pollIntervalMs` and emits a `NetEvent` for each newly observed socket in `ESTABLISHED`/`SYN-SENT` state, resolving the owning PID by matching the socket's inode against `/proc/<pid>/fd` symlinks (cached, rebuilt lazily). The `/proc/net/tcp{,6}` line parser is exposed as a public static test seam (`NetworkMonitorService.ParseLine`) so the `Tester` can verify it on hosts without `/proc`.
- **BehaviorEngine** (`Services/BehaviorEngine.cs`) is the "behavior" brain: a pure, synchronous, reflection-free class. An event *satisfies* a condition when the condition's `Type` matches the event kind and every set field of the condition matches the event (unset fields match anything). Satisfying events accumulate in a **per-target sliding window** of `rule.Window`; the rule fires when *every* condition has been satisfied by at least one event in the window **and** the window holds at least `minMatches` events. The window is keyed per target (pid / path / remote endpoint) on purpose: a multi-condition rule must correlate events from the *same* target, not mix a `/tmp` process from one pid with a network event from another. Firing is throttled by a per-rule + per-target cooldown (`cooldownSeconds`).
- **HostService** wires its collaborators manually in the constructor (`BehaviorEngine`, `ResponseService` with `LinuxProcessKiller` + `ProcessCommandRunner`, plus the event sources) and starts/stops them with a 5 s graceful shutdown budget. It is the orchestrator.
- On a rule firing, `HostService.OnEventEmitted` dispatches **detached** (`Task.Run`) so the response never blocks the source's poll loop. It calls `IResponseService.AlertAsync` (always) and then the severity-specific action: `Kill` → `KillAsync(pid)`, `Quarantine` → `QuarantineAsync(path)`, `Alert` → nothing further, `NetBlock` → `NetBlockAsync(remoteAddr)` (extracted from the `NetEvent`).
- **ResponseService** takes `IProcessKiller` (Kill) and `ICommandRunner` (Quarantine) in its constructor so the `Tester` can inject fakes and record what would have been executed. `NetBlock` goes through the same `ICommandRunner` seam: `ResponseService` internally builds an `IptablesService(runner)`. Every method is dry-run aware: with `dryRun: true` the action is logged instead of executed.
- **IptablesService** (`Services/IptablesService.cs`) jails an IP by inserting a `sherrif:<ip>`-commented `DROP` rule at the head of the `INPUT` chain (`iptables` for IPv4, `ip6tables` for IPv6). It is idempotent (`IsJailedAsync` checks the chain first), only ever touches rules carrying the `sherrif:` comment prefix, and exposes `JailAsync`/`UnjailAsync`/`IsJailedAsync`/`GetJailedIpsAsync`/`CleanupAllJailsAsync`.

## Hard constraints — do not change without explicit request

- **No dependency injection** other than to bootstrap between `Program.cs` and `HostService.cs`. Wire services manually; don't introduce DI containers or constructor-injected service graphs beyond that one hop.
- **Zero new packages.** The only external package reference is `Microsoft.Extensions.Hosting` (which brings `Options` and `Logging.Abstractions`). No new dependencies, no plugin systems, no web UI or remote management. It is deliberately just the behavior loop.
- **No reflection.** Keep JSON deserialization on the source-generated `SherrifJsonContext`; avoid `Type.GetType`, dynamic proxies, `Activator.CreateInstance` on open generics, and any API that relies on reflection over types the trimmer can't see.
- **libc-only native surface.** P/Invoke goes through `LinuxSyscalls` using the source-generated `[LibraryImport]` attribute (trim-safe, AOT-safe). The only native dependencies are `libc` (always present), `mv`/`chmod` (quarantine), and `iptables`/`ip6tables` (netblock). No bundled native libraries.
- **Per-target correlation.** The `BehaviorEngine` window and cooldown are keyed per target. Do not "simplify" this into a single shared window — that would let a multi-condition rule fire by mixing events from unrelated processes (a real bug the Tester guards against).
- **No Alert rules in shipped sherrif.json** The rules that ship with the program should all be actionable not log generating. The Alert state is there for sysadmins (the end user) to be able to downgrade rule sor make their own alerts.

## Already implemented (no work needed here)

- **Kill** response: `LinuxProcessKiller` sends SIGTERM, then polls `kill(pid, 0)` every 50 ms up to the 2 s grace period and only escalates to SIGKILL if the process is still alive (a process that exits on its own never gets SIGKILL). `ResponseService.KillAsync` logs a failure both when the killer returns `false` (its contract) and when it throws.
- **Quarantine** response: `ResponseService.QuarantineAsync` moves the file under `quarantineDir/<timestamp>/` (timestamped subdir so repeated quarantines never collide) and `chmod 000`s it, preserving evidence.
- **NetBlock** response: `ResponseService.NetBlockAsync` → `IptablesService.JailAsync` inserts a `sherrif:<ip>`-commented `DROP` rule at the head of the `INPUT` chain (`iptables`/`ip6tables`). Idempotent, only touches `sherrif:`-commented rules.
- **Network monitoring**: `NetworkMonitorService` polls `/proc/net/tcp{,6}` and emits `NetEvent`s (see the event-sources bullet above).
- **Dry-run** mode: every response action is dry-run aware; the shipped `sherrif.json` has `dryRun: true`.
- **Per-target window + cooldown** in `BehaviorEngine` (see the hard constraint above).
- **Phase 5 — Hardening.** The `deploy/sherrif.service` systemd unit (with `CAP_KILL` / `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` ambient capabilities and hardening), trimming verification (`dotnet publish` + a `strings` check for no leftover reflection), and the JSONL alert sink (`ResponseService.AlertAsync` appends one JSON line per alert to `alertLogPath`, default `/var/log/sherrif/alerts.jsonl`).
- **Phase 6 — Tester expansion + default ruleset.** `Tester` Parts L (known-good programs that the current rules must **not** flag) and M (known common-Linux-malware patterns, simulated conditions, that the current ruleset **should** catch), plus the default `sherrif.json` that ships with the product.
- **Phase 7 — Realtime process detection.** `FanotifyProcessService` (see the event-sources bullet above) detects child processes via `fanotify` `FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD` in realtime, marking every mount point from `/proc/mounts`, with the `/proc` poller kept as a failsafe and a shared `IPidTracker` deduplicating PIDs across both sources.

## Conventions

- The logging types (`Log`, `Logger`, `ILogger`) are the project's **own minimal logger** in `Logger.cs` (namespace `Sherrif`) — it is *not* NLog and there is no logging package reference. Levels are `Debug` / `Information` / `Warning` / `Error`; `Error` writes to stderr, the rest to stdout.
- Log output uses the `<ComponentName>: message` prefix style (e.g. `<HostService>:`, `<ResponseService>:`), produced by the logger's context. Follow it for new components.
- The logger takes a format string with **numbered tokens** — `{0}`, `{1}`, `{2}`, … — one per parameter passed, in order (i.e. `string.Format` style). Do not use named placeholders, arbitrary placeholder strings, or C# string interpolation (`$"..."`) to build log messages; pass the values as separate arguments instead.
- Child loggers are instantiated **per class** via the project's `Log.ForContext<T>()` — declare a field and assign it (e.g. `private readonly ILogger _logger = Log.ForContext<HostService>();`). Do not inject `ILogger` through DI or share one global logger instance across classes — each class gets its own contextual child logger.
- Tests can redirect all log output by setting the static **`Log.DefaultSink`** (`Action<string>`) to capture lines instead of writing to the console; `Tester/Program.cs` uses this both for quiet runs and to assert on logged messages (via the `LastLogContains(fragment)` and `CountLogsContaining(fragment)` helpers).
- **Trim safety matters.** The publish pipeline trims aggressively (`PublishTrimmed` + `InvariantGlobalization` are set in `Sherrif.csproj`); keep JSON deserialization on the source-generated `SherrifJsonContext` and avoid reflection-based APIs (the code comments call this out — respect them).
- External process execution goes through the **`ICommandRunner`** abstraction (`ProcessCommandRunner` is the real implementation) so tests can substitute a fake runner. New shell-outs should go through it, not raw `Process`.
- Process killing goes through the **`IProcessKiller`** abstraction (`LinuxProcessKiller` is the real implementation) so tests can substitute a recording killer. The killer reports failure by **returning `false`** (its contract), not by throwing — handle both the `false` return and exceptions.
- Event sources are started manually by `HostService` (via `StartAsync`), not registered as `IHostedService`s — do **not** also register them as hosted services, or they would start twice.
- Keep the binary self-contained: the only external package reference is `Microsoft.Extensions.Hosting`. No new dependencies, no plugin systems, no web UI or remote management.
- **.NET 10 gotcha:** `System.Net.IPAddress.Parse(byte[])` throws `FormatException` for valid 4/16-byte arrays on .NET 10 (verified on 10.0.16). Use the `new IPAddress(byte[])` constructor instead — `NetworkMonitorService.TryParseEndpoint` does this and the comment there explains why.

## Build & test

```bash
# Run locally (any OS)
dotnet run --project Sherrif.csproj

# Publish trimmed single-file Linux x64 binary
dotnet publish Sherrif.csproj -c Release -r linux-x64 \
    --self-contained true /p:PublishSingleFile=true /p:PublishTrimmed=true

# Self-contained test harness (no external test framework) — must print "ALL TESTS PASSED"
dotnet run --project Tester
```

The `Tester/` project is the only test setup (it references `Sherrif.csproj` directly); add new checks there rather than introducing a test framework. Follow its existing structure:

- Labeled sections (`Part A`, `Part B`, …) with a header comment describing what each covers; append new parts at the end.
- Assertions go through the local `Check(name, bool)` helper, which prints `PASS`/`FAIL  <name>` and counts failures.
- The final line must be exactly `ALL TESTS PASSED` (or `N TEST(S) FAILED`), and the process exit code is the failure count — keep both.
- Use the static test seams instead of long real-time waits where possible: `Log.DefaultSink` to capture/assert log lines, and the `HostService` constructor's optional `sources`/`response` parameters to drive the real engine with a scripted `IEventSource` and a recording `IProcessKiller`/`ICommandRunner`.
- The `BehaviorEngine` is the only stateful piece under test; give each scenario a **fresh engine** so window/cooldown state never leaks between checks.
- Scratch files go in a unique directory under `Path.GetTempPath()` and are deleted when done.
