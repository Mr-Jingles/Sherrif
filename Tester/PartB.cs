using Microsoft.Extensions.Options;
using Sherrif;
using Sherrif.Models;
using Sherrif.Services;

namespace Tester;

/// <summary>
/// Part B: HostService boots and shuts down gracefully.
/// </summary>
internal static class PartB
{
    public static async Task RunAsync(TestContext ctx, SherrifOptions? options)
    {
        var service = new HostService(Options.Create(options ?? new SherrifOptions { AlertLogPath = ctx.TempAlertLog }));
        var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var started = false;
        try
        {
            await service.StartAsync(startCts.Token);
            started = true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  (StartAsync threw: {ex.Message})");
        }
        ctx.Check("HostService.StartAsync completes", started);
        ctx.Check("startup logged", ctx.LastLogContains("Starting up..."));

        // Give the poll loop a moment to tick at least once.
        await Task.Delay(600);

        var stopped = false;
        try
        {
            await service.StopAsync(stopCts.Token);
            stopped = true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  (StopAsync threw: {ex.Message})");
        }
        ctx.Check("HostService.StopAsync completes", stopped);
        ctx.Check("shutdown logged", ctx.LastLogContains("Stopping service..."));

        // Phase 7: the fanotify realtime source probes at startup. On this (Windows)
        // test host fanotify_init throws DllNotFoundException, so the source logs
        // "polling only" and stays idle — the /proc poller remains the failsafe.
        ctx.Check("fanotify: probe failed gracefully on non-Linux (polling only)", ctx.LastLogContains("polling only"));

        service.Dispose();
    }
}
