using Sherrif.Interfaces;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part I: IptablesService — direct checks of the jail/unjail/list state
/// machine, driven by a runner that returns canned `iptables -S OUTPUT` output
/// (so IsJailed/GetJailedIps see a consistent chain state across calls).
/// </summary>
internal static class PartI
{
    public static async Task RunAsync(TestContext ctx)
    {
        var iptRunner = new CannedCommandRunner();
        var ipt = new IptablesService(iptRunner);

        var jailOk = await ipt.JailAsync("203.0.113.9");
        ctx.Check("iptables: JailAsync inserts a sherrif:-commented DROP rule",
            jailOk && iptRunner.Invocations.Any(i => i.FileName == "iptables" &&
                i.Args.Count == 10 &&
                i.Args[0] == "-I" && i.Args[1] == "OUTPUT" &&
                i.Args[2] == "-d" && i.Args[3] == "203.0.113.9" &&
                i.Args[4] == "-m" && i.Args[5] == "comment" &&
                i.Args[6] == "--comment" && i.Args[7] == "sherrif:203.0.113.9" &&
                i.Args[8] == "-j" && i.Args[9] == "DROP"));

        // Simulate the chain now carrying the rule: a second JailAsync must be a no-op.
        iptRunner.ListOutput = "iptables: Chain OUTPUT (policy ACCEPT)\n" +
            "-A OUTPUT -d 203.0.113.9/32 -m comment --comment sherrif:203.0.113.9 -j DROP\n";
        ctx.Check("iptables: IsJailedAsync sees the sherrif: rule", await ipt.IsJailedAsync("203.0.113.9"));
        var insertsBefore = iptRunner.Invocations.Count(i => i.Args.Count > 0 && i.Args[0] == "-I");
        var alreadyJailed = await ipt.JailAsync("203.0.113.9");
        ctx.Check("iptables: second JailAsync is a no-op (already jailed)",
            !alreadyJailed && iptRunner.Invocations.Count(i => i.Args.Count > 0 && i.Args[0] == "-I") == insertsBefore);

        // Unjail removes the rule (looping while the canned chain still shows it).
        var unjailOk = await ipt.UnjailAsync("203.0.113.9");
        ctx.Check("iptables: UnjailAsync removes the sherrif: rule",
            unjailOk && iptRunner.Invocations.Any(i => i.FileName == "iptables" &&
                i.Args.Count == 10 &&
                i.Args[0] == "-D" && i.Args[1] == "OUTPUT" &&
                i.Args[2] == "-d" && i.Args[3] == "203.0.113.9" &&
                i.Args[4] == "-m" && i.Args[5] == "comment" &&
                i.Args[6] == "--comment" && i.Args[7] == "sherrif:203.0.113.9" &&
                i.Args[8] == "-j" && i.Args[9] == "DROP"));

        // GetJailedIps parses both v4 and v6 chains and ignores foreign rules.
        iptRunner.ListOutput = "iptables: Chain OUTPUT (policy ACCEPT)\n" +
            "-A OUTPUT -d 198.51.100.7/32 -m comment --comment sherrif:198.51.100.7 -j DROP\n" +
            "-A OUTPUT -d 192.0.2.10/32 -m comment --comment other-tool -j DROP\n";
        iptRunner.ListOutput6 = "ip6tables: Chain OUTPUT (policy ACCEPT)\n" +
            "-A OUTPUT -d 2001:db8::5/128 -m comment --comment sherrif:2001:db8::5 -j DROP\n";
        var jailed = await ipt.GetJailedIpsAsync();
        ctx.Check("iptables: GetJailedIpsAsync lists sherrif: rules from v4 + v6 chains",
            jailed.Count == 2 && jailed.Contains("198.51.100.7") && jailed.Contains("2001:db8::5"));
        ctx.Check("iptables: foreign (non-sherrif) rules are ignored", !jailed.Contains("192.0.2.10"));

        // IPv6 addresses go through ip6tables.
        var v6Runner = new CannedCommandRunner();
        var v6Ipt = new IptablesService(v6Runner);
        var v6Ok = await v6Ipt.JailAsync("2001:db8::5");
        ctx.Check("iptables: IPv6 jail uses ip6tables",
            v6Ok && v6Runner.Invocations.Any(i => i.FileName == "ip6tables" &&
                i.Args.Count == 10 &&
                i.Args[0] == "-I" && i.Args[1] == "OUTPUT" &&
                i.Args[2] == "-d" && i.Args[3] == "2001:db8::5" &&
                i.Args[6] == "--comment" && i.Args[7] == "sherrif:2001:db8::5" &&
                i.Args[8] == "-j" && i.Args[9] == "DROP"));
    }
}
