using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part J: NetworkMonitorService — /proc/net/tcp{,6} line parsing (the same
/// parser the poll loop uses; exercised via the test seam on this host).
/// </summary>
internal static class PartJ
{
    public static void Run(TestContext ctx)
    {
        var header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        var v4Line = "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        var v4Conn = "   1: 0100007F:9C3E 090D000B:1E24 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 4 28 10 -1";
        var v6Line = "   2: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0";
        var v6Conn = "   3: 00000000000000000000000001000000:9C3E B80D0120000000000000000005000000:1E24 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 20 4 28 10 -1";

        ctx.Check("monitor: header line is skipped", NetworkMonitorService.ParseLine(header) is null);
        ctx.Check("monitor: malformed line is skipped", NetworkMonitorService.ParseLine("garbage line") is null);

        var parsedV4 = NetworkMonitorService.ParseLine(v4Line);
        ctx.Check("monitor: v4 line parses (inode, local, state)",
            parsedV4 is not null && parsedV4.Value.Inode == 12345 && parsedV4.Value.LocalIp == "127.0.0.1" && parsedV4.Value.State == "0A");

        var parsedConn = NetworkMonitorService.ParseLine(v4Conn);
        ctx.Check("monitor: v4 connection parses (remote ip + port)",
            parsedConn is not null && parsedConn.Value.RemoteIp == "11.0.13.9" && parsedConn.Value.RemotePort == 7716 && parsedConn.Value.State == "01");

        var parsedV6 = NetworkMonitorService.ParseLine(v6Line);
        ctx.Check("monitor: v6 line parses (loopback + inode)",
            parsedV6 is not null && parsedV6.Value.LocalIp == "::1" && parsedV6.Value.Inode == 11111);

        var parsedV6Conn = NetworkMonitorService.ParseLine(v6Conn);
        ctx.Check("monitor: v6 connection parses (remote ip + port)",
            parsedV6Conn is not null && parsedV6Conn.Value.RemoteIp == "2001:db8::5" && parsedV6Conn.Value.RemotePort == 7716);
    }
}
