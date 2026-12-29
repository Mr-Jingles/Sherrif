# Sherrif

[![.NET 10](https://img.shields.io/badge/.NET-10-blue.svg)](https://dotnet.microsoft.com/download/dotnet/10)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Sherrif** is a small, single-binary, behavior-based anti-malware service for Linux. Instead of matching known signatures, it watches what processes *do* — where they run from, what they spawn, what they touch on disk, where they connect to — and correlates those behaviors against rules you define. When a rule fires it takes a response: kill the process, quarantine the file, or block the network.

The goal is to keep the behavior of a host intrusion-prevention tool while dropping its weight — no eBPF toolchain, no agent framework, no signature database, no configuration sprawl. Sherrif is one trimmed, self-contained .NET 10 binary that runs as a systemd service on Linux and depends on nothing but `libc` (for `kill(2)`, `inotify`, and `fanotify`), `mv`/`chmod` (for the quarantine action), and `iptables`/`ip6tables` (for the network-block action).

## How it works

- **Rules** are defined in a single JSON file (`sherrif.json`). Each rule names a set of **conditions** (process, file, or network), a **correlation window**, a **minimum match count**, an optional **allowlist** of paths to ignore, and a **severity** that decides the response.
- **Event sources** feed the engine. `ProcessMonitorService` polls `/proc` every `pollIntervalMs` (default 250 ms) and emits a `ProcessEvent` for each newly observed PID (name, path, parent, uid, args). `FanotifyProcessService` uses `fanotify` `FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD` (libc P/Invoke) to detect child processes in realtime — the kernel reports each spawn the moment it happens, no polling. It marks every mount point read from `/proc/mounts`, so it works on filesystems with multiple mounts, and re-adds the marks if the kernel reports `FAN_Q_OVERFLOW`. Both process sources share an `IPidTracker` so a PID is emitted exactly once regardless of which source sees it first. `FileWatchService` uses `inotify` (libc P/Invoke) on the configured `watchPaths` (missing paths are skipped quietly) and emits a `FileEvent` the moment a file is created, modified, or moved. `NetworkMonitorService` polls `/proc/net/tcp{,6}` and emits a `NetEvent` for each newly observed socket in `ESTABLISHED`/`SYN-SENT` state, resolving the owning PID by matching the socket's inode against `/proc/<pid>/fd` symlinks (cached).
- **BehaviorEngine** is the "behavior" brain: a pure, synchronous, reflection-free class. An event *satisfies* a condition when the condition's type matches the event kind and every set field matches. Satisfying events accumulate in a **per-target sliding window**; the rule fires when *every* condition has been satisfied by at least one event in the window **and** the window holds at least `minMatches` events. Multi-condition rules therefore correlate across events from the *same* target (e.g. a process exec'd from `/tmp` **plus** a network connection from that same PID within the window) — not across unrelated processes.
- **Responses** are dispatched by `HostService` when a rule fires, chosen by the rule's severity:
  - `Kill` — `kill(2)` SIGTERM, then waits up to a 2 s grace period for exit and only escalates to SIGKILL if the process is still alive (requires `CAP_KILL`).
  - `Quarantine` — `mv` the file under `quarantineDir/<timestamp>/` and `chmod 000` it, preserving evidence.
  - `Alert` — a structured log line, plus a JSONL sink (`/var/log/sherrif/alerts.jsonl`).
  - `NetBlock` — `IptablesService` inserts a `sherrif:`-commented `DROP` rule for the remote address at the head of the `INPUT` chain (`iptables` for IPv4, `ip6tables` for IPv6). Rules are idempotent (a second jail of the same address is a no-op) and only Sherrif's own `sherrif:`-commented rules are ever touched.
- **Cooldown** is per-rule and per-target (`cooldownSeconds`, default 60 s) so one bad process cannot spam responses.
- **Dry-run** (`dryRun: true`, the shipped default) logs every action instead of executing it, which is what makes rollout safe.

## Configuration

`sherrif.json` lives next to the executable:

```json
{
  "pollIntervalMs": 250,
  "watchPaths": ["/usr/local/bin", "/opt", "/tmp"],
  "quarantineDir": "/var/lib/sherrif/quarantine",
  "alertLogPath": "/var/log/sherrif/alerts.jsonl",
  "cooldownSeconds": 60,
  "dryRun": true,
  "rules": [
    {
      "name": "shell-spawn-from-tmp",
      "description": "A shell interpreter spawned by a process running out of /tmp is a classic dropper pattern.",
      "severity": "Kill",
      "conditions": [
        { "type": "Process", "processName": "^(sh|bash|dash|zsh)$", "parentProcess": ".*" }
      ],
      "window": "00:00:30",
      "minMatches": 1,
      "ignorePaths": ["/usr/local/bin", "/opt"]
    },
    {
      "name": "outbound-from-quarantine",
      "description": "A quarantined or /tmp-resident process opening an outbound connection.",
      "severity": "NetBlock",
      "conditions": [
        { "type": "Net", "remotePort": "443,8080,8443" }
      ],
      "window": "00:01:00",
      "minMatches": 3,
      "ignorePaths": []
    }
  ]
}
```

Top-level fields:

| Field             | Meaning                                                        |
|-------------------|----------------------------------------------------------------|
| `pollIntervalMs`  | `/proc` poll interval for the process monitor                  |
| `watchPaths`      | Directories watched with `inotify` for file events             |
| `quarantineDir`   | Root directory quarantined files are moved into                |
| `alertLogPath`    | JSONL file alerts are appended to (default `/var/log/sherrif/alerts.jsonl`) |
| `cooldownSeconds` | Per-rule, per-target cooldown that suppresses repeat responses |
| `dryRun`          | When `true`, actions are logged instead of executed            |
| `rules`           | The behavior rules (see below)                                 |

Per-rule fields:

| Field         | Meaning                                                            |
|---------------|--------------------------------------------------------------------|
| `name`        | Rule name (used in logs and alerts)                                |
| `description` | Human-readable description (carried into the alert)                |
| `severity`    | `Alert` \| `Kill` \| `Quarantine` \| `NetBlock`                   |
| `conditions`  | List of conditions — **all** must be satisfied (AND)               |
| `window`      | Correlation window (a .NET `TimeSpan`, e.g. `"00:00:30"`)          |
| `minMatches`  | Minimum number of satisfying events in the window to fire          |
| `ignorePaths` | Allowlist — events whose path matches are invisible to the rule    |

Per-condition fields (unset fields match anything):

| Field           | Meaning                                                        |
|-----------------|----------------------------------------------------------------|
| `type`          | `Process` \| `File` \| `Net` — the event kind this condition matches |
| `processName`   | .NET regex matched against the process name                    |
| `path`          | .NET regex matched against the process or file path            |
| `parentProcess` | .NET regex matched against the parent process name             |
| `uid`           | Exact numeric uid to match                                     |
| `remotePort`    | Comma-separated list of remote ports (e.g. `"443,8080"`)       |
| `remoteIp`      | .NET regex / CIDR matched against the remote address           |

## Build & deploy

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).

```bash
# Run locally (any OS, for development)
dotnet run --project Sherrif.csproj

# Publish a trimmed single-file binary for Linux x64
dotnet publish Sherrif.csproj -c Release -r linux-x64 \
    --self-contained true /p:PublishSingleFile=true /p:PublishTrimmed=true
```

Deploy to the target host (the service file expects `/opt/sherrif`):

```bash
sudo mkdir -p /opt/sherrif
sudo cp bin/Release/net10.0/publish/linux-x64/Sherrif /opt/sherrif/sherrif
sudo chmod +x /opt/sherrif/sherrif
# put your sherrif.json next to it, then:
sudo cp deploy/sherrif.service /etc/systemd/system/sherrif.service
sudo systemctl daemon-reload
sudo systemctl enable --now sherrif
journalctl -u sherrif -f
```

Sherrif needs permission to run `kill(2)` (`CAP_KILL`, or same-uid), to use `fanotify` for realtime process detection (`CAP_SYS_ADMIN`), and, for the quarantine action, to run `mv`/`chmod` (root, or the appropriate capabilities). The `deploy/sherrif.service` unit carries the systemd hardening and the `CAP_KILL` / `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` ambient capabilities.

## Example output

```text
Starting Sherrif application...
Loading configuration from /opt/sherrif/sherrif.json
<HostService>: Starting up...
<ProcessMonitorService>: Started (poll interval 250 ms)
<FileWatchService>: Watching 3 path(s)
<HostService>: Finished Start up

# ... after a shell is spawned by a process running out of /tmp ...

<ResponseService>: ALERT rule=shell-spawn-from-tmp severity=Kill — A shell interpreter spawned by a process running out of /tmp is a classic dropper pattern. :: pid=4242 name=bash path=/tmp/xmrig
<ResponseService>: [dry-run] Would kill pid 4242.

# ... after a watched file is created ...

<ResponseService>: ALERT rule=... severity=Quarantine — ... :: path=/tmp/payload
<ResponseService>: [dry-run] Would quarantine /tmp/payload.

# ... after a beacon to a remote port is detected ...

<ResponseService>: ALERT rule=outbound-from-quarantine severity=NetBlock — A quarantined or /tmp-resident process opening an outbound connection. :: pid=4242 192.0.2.10:51234 -> 198.51.100.7:443 (ESTABLISHED)
<ResponseService>: [dry-run] Would netblock 198.51.100.7.
```

## Limitations

- **Process detection is realtime + polling.** `FanotifyProcessService` uses `fanotify` `FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD` to detect child processes the moment they spawn (requires `CAP_SYS_ADMIN` and kernel ≥ 4.9), marking every mount point from `/proc/mounts` so it covers filesystems with multiple mounts. The `/proc` poller (`ProcessMonitorService`) remains as a failsafe for any process the fanotify source misses (e.g. if the fanotify probe fails at startup). Both sources share an `IPidTracker` so a PID is emitted exactly once.
- **Network monitoring is poll-based and best-effort.** `NetworkMonitorService` reads `/proc/net/tcp{,6}` every `pollIntervalMs`; a socket that opens and closes within one interval is missed, and PID resolution depends on the owning process still holding the fd. `NetBlock` blocks the *remote address* in the `INPUT` chain (inbound direction) — it stops the connection, not the outbound request.
- **No persistent state.** Windows, cooldowns, and the process tree live in memory; a restart resets them.
- **Alert sink is log + JSONL.** Alerts are written to the structured log and to a JSONL file (`/var/log/sherrif/alerts.jsonl` by default, configurable via `alertLogPath`).
- **One process per host.** There is no clustering, web UI, or remote management — it is deliberately just the behavior loop.

## Testing

A self-contained test harness lives in `Tester/` (no external test framework):

```bash
dotnet run --project Tester
# ALL TESTS PASSED
```

It covers configuration deserialization (source-generated, trim-safe), `HostService` boot/shutdown (including the fanotify probe-failure path on non-Linux hosts), the `BehaviorEngine` (multi-condition correlation, per-target cooldown, `minMatches`, allowlist, parent-process and uid matching, window expiry), the `IPidTracker` shared PID-claim mechanism (first-claim-wins, re-claim after `Forget`), the response actions (dry-run vs. live kill, quarantine, and netblock, with a recording killer and command runner), four end-to-end scenarios (dropper → Kill, file drop → Quarantine, beacon → NetBlock, and cooldown suppression of a repeat beacon) driven through the real pipeline with a scripted event source, `FanotifyProcessService` start/stop graceful degradation on non-Linux hosts, direct `IptablesService` checks (jail/unjail/idempotency/`sherrif:`-rule listing for IPv4 and IPv6), and the `NetworkMonitorService` `/proc/net/tcp{,6}` line parser (header, malformed, IPv4, and IPv6 rows).

## AI Assistant Config

This solution uses `.github/copilot-instructions.md` to hold its rules for AI agents and code assistance tools.

## License

[MIT](LICENSE) — see the [LICENSE](LICENSE) file. Copyright (c) 2026 Edward Collins.

---

*Built with qwen3.8.*
