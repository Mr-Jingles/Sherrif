using Sherrif;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part C: BehaviorEngine — pure matching, correlation, cooldown, allowlist.
/// Each check gets a fresh engine so window/cooldown state never leaks between
/// scenarios (the engine is the only stateful piece under test).
///
/// The rule set below mirrors the shipped sherrif.json rules (same names,
/// severities, conditions) so the engine semantics are tested against the
/// same shapes the product ships with.
/// </summary>
internal static class PartC
{
    public static void Run(TestContext ctx)
    {
        SherrifOptions EngineOptions() => new()
        {
            PollIntervalMs = 250,
            DryRun = true,
            CooldownSeconds = 60,
            AlertLogPath = ctx.TempAlertLog,
            Rules = new List<BehaviorRule>
            {
                new()
                {
                    Name = "tmp-dropper",
                    Description = "Exec from /tmp that opens a network connection",
                    Severity = Severity.Kill,
                    Window = TimeSpan.FromSeconds(10),
                    MinMatches = 2,
                    Conditions = new List<Condition>
                    {
                        new() { Type = EventType.Process, Path = "^/tmp/" },
                        new() { Type = EventType.Net }
                    }
                },
                new()
                {
                    Name = "shell-spawn",
                    Severity = Severity.Alert,
                    Window = TimeSpan.FromSeconds(30),
                    MinMatches = 1,
                    Conditions = new List<Condition>
                    {
                        new() { Type = EventType.Process, ProcessName = "^(sh|bash)$" }
                    },
                    IgnorePaths = new List<string> { "/usr/local/bin" }
                },
                new()
                {
                    Name = "beacon",
                    Severity = Severity.NetBlock,
                    Window = TimeSpan.FromSeconds(30),
                    MinMatches = 2,
                    Conditions = new List<Condition>
                    {
                        new() { Type = EventType.Net, RemotePort = "7777" }
                    }
                },
                new()
                {
                    Name = "cron-child",
                    Severity = Severity.Kill,
                    Window = TimeSpan.FromSeconds(30),
                    MinMatches = 1,
                    Conditions = new List<Condition>
                    {
                        new()
                        {
                            Type = EventType.Process,
                            ProcessName = "^bash$|^sh$|^zsh$",
                            ParentProcess = "^cron$",
                            Path = "^/tmp/|^/var/tmp/|^/dev/shm/|^/home/[^/]+/|^/root/"
                        }
                    }
                },
                new()
                {
                    Name = "non-root-only",
                    Severity = Severity.Kill,
                    Window = TimeSpan.FromSeconds(30),
                    MinMatches = 1,
                    Conditions = new List<Condition>
                    {
                        new()
                        {
                            Type = EventType.File,
                            Path = "^/etc/(sudoers|sudoers\\.d/|shadow|pam\\.d/|security/|ssh/sshd_config|ld\\.so\\.preload|ld\\.so\\.conf\\.d/|nsswitch\\.conf|hosts\\.deny|hosts\\.allow)|^/root/\\.ssh/"
                        },
                        new() { Type = EventType.Process, Uid = "^(?!0$)\\d+$" }
                    }
                }
            }
        };

        var t0 = DateTime.UtcNow;

        // C1: one condition satisfied is not enough — the Net half must also arrive.
        // (The event's uid=1000 may legitimately fire the non-root-only rule; the
        // assertion is that the tmp-dropper rule — which needs BOTH halves — does not.)
        {
            var engine = new BehaviorEngine(EngineOptions());
            var none = engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "/tmp/xmrig --donate", t0), t0);
            ctx.Check("dropper: process-from-/tmp alone does not fire", none.All(a => a.RuleName != "tmp-dropper"));

            var fired = engine.Process(new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("dropper: process + net within window fires", fired.Count == 1);
            ctx.Check("dropper: alert carries rule name + Kill severity",
                fired.Count == 1 && fired[0].RuleName == "tmp-dropper" && fired[0].Severity == Severity.Kill);
        }

        // C2: cooldown — the same target re-firing within CooldownSeconds is suppressed.
        // (The uid=1000 events also fire the non-root-only rule; the assertions are
        // scoped to the tmp-dropper rule, which is what the cooldown is being tested on.)
        {
            var engine = new BehaviorEngine(EngineOptions());
            engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0), t0);
            var first = engine.Process(new NetEvent(4242, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("cooldown: first burst fires", first.Any(a => a.RuleName == "tmp-dropper"));

            engine.Process(new ProcessEvent(4242, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0.AddSeconds(2)), t0.AddSeconds(2));
            var second = engine.Process(new NetEvent(4242, "10.0.0.5:41001", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(3)), t0.AddSeconds(3));
            ctx.Check("cooldown: duplicate burst for same pid is suppressed", second.All(a => a.RuleName != "tmp-dropper"));

            // A different target is NOT on cooldown and still fires.
            engine.Process(new ProcessEvent(9999, 1, "init", "xmrig", "/tmp/xmrig2", "/tmp", 1000, "", t0.AddSeconds(4)), t0.AddSeconds(4));
            var other = engine.Process(new NetEvent(9999, "10.0.0.6:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(5)), t0.AddSeconds(5));
            ctx.Check("cooldown: different pid still fires", other.Any(a => a.RuleName == "tmp-dropper"));
        }

        // C3: minMatches — one beacon hit is not enough, two within the window are.
        {
            var engine = new BehaviorEngine(EngineOptions());
            var one = engine.Process(new NetEvent(111, "10.0.0.9:50000", "198.51.100.7", 7777, "SYN-SENT", t0), t0);
            ctx.Check("beacon: single hit does not fire (minMatches=2)", one.Count == 0);

            var two = engine.Process(new NetEvent(111, "10.0.0.9:50001", "198.51.100.7", 7777, "SYN-SENT", t0.AddSeconds(2)), t0.AddSeconds(2));
            ctx.Check("beacon: second hit within window fires", two.Count == 1 && two[0].RuleName == "beacon");
        }

        // C4: allowlist — a shell under an ignored path is invisible to the rule.
        {
            var engine = new BehaviorEngine(EngineOptions());
            var ignored = engine.Process(new ProcessEvent(222, 1, "init", "bash", "/usr/local/bin/bash", "/root", 0, "bash -c id", t0), t0);
            ctx.Check("allowlist: shell under /usr/local/bin is ignored", ignored.Count == 0);

            var real = engine.Process(new ProcessEvent(223, 1, "init", "bash", "/bin/bash", "/root", 0, "bash -c id", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("allowlist: shell outside ignored paths fires", real.Count == 1 && real[0].RuleName == "shell-spawn");
        }

        // C5: parent-process correlation — cron-child fires only for a shell
        // spawned by cron AND running from a suspicious location.
        {
            var engine = new BehaviorEngine(EngineOptions());
            var fromCron = engine.Process(new ProcessEvent(333, 44, "cron", "bash", "/tmp/payload.sh", "/tmp", 1000, "bash /tmp/payload.sh", t0), t0);
            ctx.Check("parent: cron-spawned shell from /tmp fires cron-child", fromCron.Any(a => a.RuleName == "cron-child"));

            var fromSshd = new BehaviorEngine(EngineOptions())
                .Process(new ProcessEvent(334, 45, "sshd", "bash", "/bin/bash", "/home/u", 1000, "bash", t0), t0);
            ctx.Check("parent: bash spawned by sshd does not fire cron-child", fromSshd.All(a => a.RuleName != "cron-child"));

            // Benign cron activity: a cron job running a system binary from
            // /usr/bin is legitimate and must not be flagged.
            var benignCron = new BehaviorEngine(EngineOptions())
                .Process(new ProcessEvent(335, 44, "cron", "bash", "/bin/bash", "/var/spool/cron", 0, "bash /usr/local/bin/backup.sh", t0), t0);
            ctx.Check("parent: benign cron job from /bin does not fire cron-child", benignCron.All(a => a.RuleName != "cron-child"));
        }

        // C6: non-root-only — a non-root process writing a privilege-escalation
        // path (sudoers) fires; the file event alone (no process) does not.
        {
            var engine = new BehaviorEngine(EngineOptions());
            var fileOnly = engine.Process(new FileEvent("/etc/sudoers", "MODIFY", 556, 1000), t0);
            ctx.Check("priv-esc: file event alone does not fire (needs the process half)", fileOnly.All(a => a.RuleName != "non-root-only"));

            var withProcess = engine.Process(new ProcessEvent(556, 1, "init", "probe", "/usr/bin/probe", "/", 1000, "probe", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("priv-esc: non-root process + sudoers write fires non-root-only", withProcess.Any(a => a.RuleName == "non-root-only"));
            ctx.Check("priv-esc: non-root-only has Kill severity", withProcess.Any(a => a.RuleName == "non-root-only" && a.Severity == Severity.Kill));
        }

        // C6b: non-root-only — root writing the same path is legitimate
        // (package manager, sysadmin) and must not fire.
        {
            var engine = new BehaviorEngine(EngineOptions());
            var rootFile = engine.Process(new FileEvent("/etc/sudoers", "MODIFY", 557, 0), t0);
            ctx.Check("priv-esc: root file event alone does not fire", rootFile.All(a => a.RuleName != "non-root-only"));

            var rootProc = engine.Process(new ProcessEvent(557, 1, "init", "apt", "/usr/bin/apt", "/", 0, "apt install sudo", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("priv-esc: root process + sudoers write does not fire", rootProc.All(a => a.RuleName != "non-root-only"));
        }

        // C6c: non-root-only — a non-root process touching a NON-priv-esc path
        // (e.g. its own config) must not fire: the rule is not a second
        // tmp-dropper, it watches privilege-escalation paths specifically.
        {
            var engine = new BehaviorEngine(EngineOptions());
            engine.Process(new FileEvent("/home/u/.bashrc", "MODIFY", 558, 1000), t0);
            var benign = engine.Process(new ProcessEvent(558, 1, "init", "bash", "/bin/bash", "/home/u", 1000, "bash", t0.AddSeconds(1)), t0.AddSeconds(1));
            ctx.Check("priv-esc: non-root process + benign path does not fire", benign.All(a => a.RuleName != "non-root-only"));
        }

        // C7: benign traffic matches nothing (the 'benign ssh session' scenario).
        {
            var engine = new BehaviorEngine(EngineOptions());
            var benign = new List<Alert>();
            benign.AddRange(engine.Process(new ProcessEvent(666, 1, "init", "sshd", "/usr/sbin/sshd", "/", 0, "sshd: user@pts", t0), t0));
            benign.AddRange(engine.Process(new NetEvent(666, "10.0.0.1:22", "192.0.2.44", 22, "ESTABLISHED", t0.AddSeconds(1)), t0.AddSeconds(1)));
            ctx.Check("benign: sshd + port-22 session fires no rule", benign.Count == 0);
        }

        // C8: events outside the window do not correlate.
        {
            var engine = new BehaviorEngine(EngineOptions());
            engine.Process(new ProcessEvent(777, 1, "init", "xmrig", "/tmp/xmrig", "/tmp", 1000, "", t0), t0);
            var late = engine.Process(new NetEvent(777, "10.0.0.5:41000", "203.0.113.9", 7777, "SYN-SENT", t0.AddSeconds(30)), t0.AddSeconds(30));
            ctx.Check("window: net event 30 s later (window=10 s) does not fire", late.Count == 0);
        }

        // C9 (Phase 7): IPidTracker — the shared PID claim mechanism that lets the
        // /proc poller and the fanotify realtime source run side by side without
        // double-firing. Pure C#, runs on any host.
        {
            var tracker = new KnownPidTracker();
            ctx.Check("pid-tracker: first claim wins", tracker.TryMarkNew(1234));
            ctx.Check("pid-tracker: second claim for same pid loses", !tracker.TryMarkNew(1234));
            ctx.Check("pid-tracker: different pid still claimable", tracker.TryMarkNew(5678));
            tracker.Forget(1234);
            ctx.Check("pid-tracker: forgotten pid can be re-claimed", tracker.TryMarkNew(1234));
        }
    }
}
