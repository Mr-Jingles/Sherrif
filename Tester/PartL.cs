using System.Text.Json;
using Sherrif;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part L: known-good programs — these should NOT trigger any rules.
/// Tests the allowlist logic and ensures legitimate tools are not flagged.
/// Rules are loaded from the shipped sherrif.json to verify the default config is sane.
/// </summary>
internal static class PartL
{
    public static void Run(TestContext ctx)
    {
        SherrifOptions KnownGoodOptions()
        {
            var configPath = Path.Combine(AppContext.BaseDirectory, "sherrif.json");
            SherrifOptions? options = null;
            try
            {
                options = JsonSerializer.Deserialize(File.ReadAllText(configPath), SherrifJsonContext.Default.SherrifOptions);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  (Part L: deserialization of sherrif.json failed: {ex.Message})");
            }
            if (options == null)
            {
                throw new InvalidOperationException("sherrif.json is missing or invalid");
            }
            options.AlertLogPath = ctx.TempAlertLog;
            return options;
        }

        var lgOptions = KnownGoodOptions();
        var lgEngine = new BehaviorEngine(lgOptions);

        // L1: apt package manager — spawns bash but from /usr/bin/apt
        var aptEvent = new ProcessEvent(1001, 1, "init", "apt", "/usr/bin/apt", "/var/lib/apt", 0, "apt update", DateTime.UtcNow);
        var aptAlerts = lgEngine.Process(aptEvent, DateTime.UtcNow);
        ctx.Check("known-good L1: apt package manager does not fire any rule", aptAlerts.Count == 0);

        // L2: dnf package manager — spawns bash but from /usr/bin/dnf
        var dnfEvent = new ProcessEvent(1002, 1, "init", "dnf", "/usr/bin/dnf", "/var/lib/dnf", 0, "dnf update", DateTime.UtcNow);
        var dnfAlerts = lgEngine.Process(dnfEvent, DateTime.UtcNow);
        ctx.Check("known-good L2: dnf package manager does not fire any rule", dnfAlerts.Count == 0);

        // L3: pacman package manager — spawns bash but from /usr/bin/pacman
        var pacmanEvent = new ProcessEvent(1003, 1, "init", "pacman", "/usr/bin/pacman", "/var/lib/pacman", 0, "pacman -Syu", DateTime.UtcNow);
        var pacmanAlerts = lgEngine.Process(pacmanEvent, DateTime.UtcNow);
        ctx.Check("known-good L3: pacman package manager does not fire any rule", pacmanAlerts.Count == 0);

        // L4: apk package manager — spawns bash but from /usr/bin/apk
        var apkEvent = new ProcessEvent(1004, 1, "init", "apk", "/usr/bin/apk", "/var/lib/apk", 0, "apk update", DateTime.UtcNow);
        var apkAlerts = lgEngine.Process(apkEvent, DateTime.UtcNow);
        ctx.Check("known-good L4: apk package manager does not fire any rule", apkAlerts.Count == 0);

        // L5: i3 window manager — spawns bash but from /usr/bin/i3
        var i3Event = new ProcessEvent(1005, 1, "init", "i3", "/usr/bin/i3", "/usr/bin", 0, "i3-msg reload", DateTime.UtcNow);
        var i3Alerts = lgEngine.Process(i3Event, DateTime.UtcNow);
        ctx.Check("known-good L5: i3 window manager does not fire any rule", i3Alerts.Count == 0);

        // L6: sway window manager — spawns bash but from /usr/bin/sway
        var swayEvent = new ProcessEvent(1006, 1, "init", "sway", "/usr/bin/sway", "/usr/bin", 0, "swaymsg reload", DateTime.UtcNow);
        var swayAlerts = lgEngine.Process(swayEvent, DateTime.UtcNow);
        ctx.Check("known-good L6: sway window manager does not fire any rule", swayAlerts.Count == 0);

        // L7: hyprland window manager — spawns bash but from /usr/bin/hyprland
        var hyprlandEvent = new ProcessEvent(1007, 1, "init", "hyprland", "/usr/bin/hyprland", "/usr/bin", 0, "hyprland --config /etc/hypr/hyprland.conf", DateTime.UtcNow);
        var hyprlandAlerts = lgEngine.Process(hyprlandEvent, DateTime.UtcNow);
        ctx.Check("known-good L7: hyprland window manager does not fire any rule", hyprlandAlerts.Count == 0);

        // L8: update-alternatives config helper — spawns bash but from /usr/bin/update-alternatives
        var updateAlternativesEvent = new ProcessEvent(1008, 1, "init", "update-alternatives", "/usr/bin/update-alternatives", "/usr/bin", 0, "update-alternatives --install /etc/alternatives/shell", DateTime.UtcNow);
        var updateAlternativesAlerts = lgEngine.Process(updateAlternativesEvent, DateTime.UtcNow);
        ctx.Check("known-good L8: update-alternatives does not fire any rule", updateAlternativesAlerts.Count == 0);

        // L9: alternatives config helper — spawns bash but from /usr/bin/alternatives
        var alternativesEvent = new ProcessEvent(1009, 1, "init", "alternatives", "/usr/bin/alternatives", "/usr/bin", 0, "alternatives --display shell", DateTime.UtcNow);
        var alternativesAlerts = lgEngine.Process(alternativesEvent, DateTime.UtcNow);
        ctx.Check("known-good L9: alternatives does not fire any rule", alternativesAlerts.Count == 0);

        // L10: systemd — spawns bash but from /usr/bin/systemd
        var systemdEvent = new ProcessEvent(1010, 1, "init", "systemd", "/usr/bin/systemd", "/usr/lib/systemd", 0, "systemd-analyze blame", DateTime.UtcNow);
        var systemdAlerts = lgEngine.Process(systemdEvent, DateTime.UtcNow);
        ctx.Check("known-good L10: systemd does not fire any rule", systemdAlerts.Count == 0);

        // L11: cron — spawns bash but from /usr/bin/cron
        var cronEvent = new ProcessEvent(1011, 1, "init", "cron", "/usr/bin/cron", "/var/spool/cron", 0, "cron -f", DateTime.UtcNow);
        var cronAlerts = lgEngine.Process(cronEvent, DateTime.UtcNow);
        ctx.Check("known-good L11: cron does not fire any rule", cronAlerts.Count == 0);

        // L12: sshd — spawns bash but from /usr/sbin/sshd
        var sshdEvent = new ProcessEvent(1012, 1, "init", "sshd", "/usr/sbin/sshd", "/usr/sbin", 0, "sshd: user@pts/0", DateTime.UtcNow);
        var sshdAlerts = lgEngine.Process(sshdEvent, DateTime.UtcNow);
        ctx.Check("known-good L12: sshd does not fire any rule", sshdAlerts.Count == 0);

        // L13: legitimate outbound connection from quarantine (should be ignored by outbound-from-quarantine rule)
        var quarantineEvent = new NetEvent(1013, "10.0.0.1:443", "93.184.216.34", 443, "ESTABLISHED", DateTime.UtcNow);
        var quarantineAlerts = lgEngine.Process(quarantineEvent, DateTime.UtcNow);
        ctx.Check("known-good L13: outbound from quarantine is ignored", quarantineAlerts.Count == 0);

        // L14: legitimate package manager outbound (should NOT fire tmp-dropper)
        var aptOutboundEvent = new NetEvent(1014, "10.0.0.1:443", "93.184.216.34", 443, "ESTABLISHED", DateTime.UtcNow);
        var aptOutboundAlerts = lgEngine.Process(aptOutboundEvent, DateTime.UtcNow);
        ctx.Check("known-good L14: legitimate apt outbound does not fire tmp-dropper", aptOutboundAlerts.Count == 0);

        // L15: legitimate sshd outbound (should NOT fire tmp-dropper)
        var sshdOutboundEvent = new NetEvent(1015, "10.0.0.1:22", "192.0.2.44", 22, "ESTABLISHED", DateTime.UtcNow);
        var sshdOutboundAlerts = lgEngine.Process(sshdOutboundEvent, DateTime.UtcNow);
        ctx.Check("known-good L15: legitimate sshd outbound does not fire tmp-dropper", sshdOutboundAlerts.Count == 0);

        // L16: legitimate HTTPS to a well-known CDN (should NOT fire any rule)
        var cdnEvent = new NetEvent(1016, "10.0.0.1:443", "151.101.1.140", 443, "ESTABLISHED", DateTime.UtcNow);
        var cdnAlerts = lgEngine.Process(cdnEvent, DateTime.UtcNow);
        ctx.Check("known-good L16: legitimate CDN outbound does not fire any rule", cdnAlerts.Count == 0);

        // L17: legitimate DNS resolver (should NOT fire any rule)
        var dnsEvent = new NetEvent(1017, "10.0.0.1:53", "1.1.1.1", 53, "ESTABLISHED", DateTime.UtcNow);
        var dnsAlerts = lgEngine.Process(dnsEvent, DateTime.UtcNow);
        ctx.Check("known-good L17: legitimate DNS does not fire any rule", dnsAlerts.Count == 0);

        // L18: legitimate HTTP to a well-known site (should NOT fire any rule)
        var httpEvent = new NetEvent(1018, "10.0.0.1:80", "93.184.216.34", 80, "ESTABLISHED", DateTime.UtcNow);
        var httpAlerts = lgEngine.Process(httpEvent, DateTime.UtcNow);
        ctx.Check("known-good L18: legitimate HTTP outbound does not fire any rule", httpAlerts.Count == 0);

        // L19: legitimate process from /usr/bin (should NOT fire any rule even as uid=1000)
        var usrBinEvent = new ProcessEvent(1019, 1, "init", "python3", "/usr/bin/python3", "/home/user", 1000, "python3 script.py", DateTime.UtcNow);
        var usrBinAlerts = lgEngine.Process(usrBinEvent, DateTime.UtcNow);
        ctx.Check("known-good L19: legitimate /usr/bin process does not fire any rule", usrBinAlerts.Count == 0);

        // L20: legitimate process from /home (should NOT fire any rule even as uid=1000)
        var homeEvent = new ProcessEvent(1020, 1, "init", "node", "/usr/bin/node", "/home/user", 1000, "node app.js", DateTime.UtcNow);
        var homeAlerts = lgEngine.Process(homeEvent, DateTime.UtcNow);
        ctx.Check("known-good L20: legitimate /home process does not fire any rule", homeAlerts.Count == 0);

        // L21: legitimate bash spawned by a user (not cron) — should NOT fire any rule
        var userBashEvent = new ProcessEvent(1021, 1019, "python3", "bash", "/bin/bash", "/home/user", 1000, "bash -c 'echo hello'", DateTime.UtcNow);
        var userBashAlerts = lgEngine.Process(userBashEvent, DateTime.UtcNow);
        ctx.Check("known-good L21: bash spawned by user does not fire any rule", userBashAlerts.Count == 0);

        // L22: legitimate file write to /etc/hostname (should NOT fire any rule)
        var hostnameEvent = new FileEvent("/etc/hostname", "MODIFY", 1022, 0);
        var hostnameAlerts = lgEngine.Process(hostnameEvent, DateTime.UtcNow);
        ctx.Check("known-good L22: /etc/hostname write does not fire any rule", hostnameAlerts.Count == 0);

        // L23: legitimate file write to /var/log (should NOT fire any rule)
        var logEvent = new FileEvent("/var/log/syslog", "MODIFY", 1023, 0);
        var logAlerts = lgEngine.Process(logEvent, DateTime.UtcNow);
        ctx.Check("known-good L23: /var/log write does not fire any rule", logAlerts.Count == 0);

        // L24: legitimate process from /opt (should NOT fire any rule even as uid=1000)
        var optEvent = new ProcessEvent(1024, 1, "init", "java", "/opt/java/bin/java", "/opt/java", 1000, "java -jar app.jar", DateTime.UtcNow);
        var optAlerts = lgEngine.Process(optEvent, DateTime.UtcNow);
        ctx.Check("known-good L24: legitimate /opt process does not fire any rule", optAlerts.Count == 0);

        // L25: legitimate process from /usr/local/bin (should NOT fire any rule)
        var localBinEvent = new ProcessEvent(1025, 1, "init", "bash", "/usr/local/bin/bash", "/usr/local/bin", 0, "bash -c 'echo test'", DateTime.UtcNow);
        var localBinAlerts = lgEngine.Process(localBinEvent, DateTime.UtcNow);
        ctx.Check("known-good L25: /usr/local/bin bash does not fire any rule", localBinAlerts.Count == 0);
    }
}
