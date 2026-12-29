using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Sherrif.Interfaces;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Orchestrator: wires the event sources, the behavior engine, and the
/// response service manually — no DI graph beyond the options wrapper — then
/// starts/stops them with a 5 s graceful shutdown budget.
///
/// Pipeline: <c>IEventSource.EventEmitted → BehaviorEngine.Process → Alert →
/// IResponseService</c>.
/// </summary>
public sealed class HostService : IHostedService, IDisposable
{
    private readonly ILogger _logger = Log.ForContext<HostService>();
    private readonly SherrifOptions _options;
    private readonly List<IEventSource> _sources = new();
    private readonly BehaviorEngine _engine;
    private readonly IResponseService _response;
    private CancellationTokenSource? _cts;
    private Task? _startTask;
    private Task? _ttlCleanupTask;

    /// <summary>How often expired netblock rules are removed (TTL enforcement).</summary>
    private static readonly TimeSpan TtlCleanupInterval = TimeSpan.FromMinutes(5);

    // <summary> Shared PID tracker: the /proc poller and the fanotify realtime source both claim PIDs through it, so a PID is emitted exactly once regardless of which source sees it first. </summary>
    private static readonly IPidTracker Tracker = new KnownPidTracker();

    /// <summary>
    /// Production constructor: wires the real sources + response service.
    /// <paramref name="sources"/> and <paramref name="response"/> are optional
    /// test seams so the Tester can drive the real engine with scripted events
    /// and a recording killer; production callers pass neither.
    /// </summary>
    public HostService(
        IOptions<SherrifOptions> options,
        IEnumerable<IEventSource>? sources = null,
        IResponseService? response = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));

        // Manual wiring: every type reachable from this constructor stays alive
        // under trimming.
        _engine = new BehaviorEngine(_options);
        _response = response ?? new ResponseService(new LinuxProcessKiller(), new ProcessCommandRunner(), _options);

        if (sources is not null && sources.Count() > 0)
        {
            _sources.AddRange(sources);
        }
        else
        {
            _sources.Add(new ProcessMonitorService(_options, Tracker));
            _sources.Add(new FanotifyProcessService(_options, Tracker));
            _sources.Add(new FileWatchService(_options));
            _sources.Add(new NetworkMonitorService(_options));
        }

        foreach (var source in _sources)
        {
            source.EventEmitted += OnEventEmitted;
        }
    }

    private void OnEventEmitted(SherrifEvent evt)
    {
        var alerts = _engine.Process(evt);
        if (alerts.Count == 0)
        {
            return;
        }

        // Dispatch detached: the subscriber runs on the source's poll loop and
        // must not block it.
        _ = Task.Run(async () =>
        {
            foreach (var alert in alerts)
            {
                try
                {
                    await _response.AlertAsync(alert).ConfigureAwait(false);

                    switch (alert.Severity)
                    {
                        case Severity.Kill:
                            int? killPid = evt switch
                            {
                                ProcessEvent p => p.Pid,
                                NetEvent netevent when netevent.Pid.HasValue => netevent.Pid.Value,
                                _ => null
                            };

                            if (killPid is { } pid)
                            {
                                await _response.KillAsync(pid).ConfigureAwait(false);
                            }
                            else
                            {
                                _logger.Warning("Rule {0} fired with severity Kill but the event carries no pid.", alert.RuleName);
                            }
                            break;

                        case Severity.Quarantine:
                            string? quarantinePath = evt switch
                            {
                                FileEvent f => f.Path,
                                _ => null
                            };

                            if (quarantinePath is not null)
                            {
                                await _response.QuarantineAsync(quarantinePath).ConfigureAwait(false);
                            }
                            else
                            {
                                _logger.Warning("Rule {0} fired with severity Quarantine but the event carries no path.", alert.RuleName);
                            }
                            break;

                        case Severity.Alert:
                            break; // alert already logged

                        case Severity.NetBlock:
                            string? blockIp = evt is NetEvent n ? n.RemoteAddr : null;

                            if (blockIp is not null)
                            {
                                await _response.NetBlockAsync(blockIp).ConfigureAwait(false);
                            }
                            else
                            {
                                _logger.Warning("Rule {0} fired with severity NetBlock but the event carries no remote address.", alert.RuleName);
                            }
                            break;

                        default:
                            _logger.Warning("No response action implemented yet for severity {0}.", alert.Severity);
                            break;
                    }
                }
                catch (Exception ex)
                {
                    _logger.Error("Response dispatch for rule {0} failed: {1}", alert.RuleName, ex.Message);
                }
            }
        });
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.Information("Starting up...");

        _cts = new CancellationTokenSource();

        // Start every source in a separate task so we don't block startup.
        _startTask = Task.WhenAll(_sources.Select(s => s.StartAsync(_cts.Token)));

        // TTL enforcement: IptablesService only *records* rule expiry; this
        // timer is what actually removes expired netblock rules (report fix #1).
        // In dry-run no rules are ever inserted, so the loop is a cheap no-op.
        if (_response is ResponseService response)
        {
            _ttlCleanupTask = Task.Run(() => TtlCleanupLoopAsync(response.Iptables, _cts.Token), CancellationToken.None);
        }

        _logger.Information("Finished Start up");
        return Task.CompletedTask;
    }

    private async Task TtlCleanupLoopAsync(IIptablesService iptables, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TtlCleanupInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    await iptables.CleanupExpiredRulesAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    // A failed cleanup tick must not kill the timer; the next
                    // tick retries. (On non-Linux hosts iptables is absent —
                    // the error is logged and the loop continues.)
                    _logger.Warning("TTL cleanup tick failed: {0}", ex.Message);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // normal shutdown
        }
    }

    /// <summary>
    /// Best-effort shutdown: sources are asked to stop with a 5 s budget, but
    /// a source that ignores cancellation is not waited on forever — the host
    /// exits regardless. In-flight response dispatches (detached tasks) may
    /// complete after StopAsync returns; that is acceptable because the
    /// actions are idempotent and dry-run-gated.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.Information("Stopping service...");

        if (_cts is null)
        {
            return;
        }

        _cts.Cancel();
        try
        {
            if (_startTask is not null)
            {
                var stopping = Task.WhenAll(_sources.Select(s => s.StopAsync(CancellationToken.None)));
                await Task.WhenAny(stopping, Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None));
            }

            // Let the TTL cleanup loop observe the cancellation and exit.
            if (_ttlCleanupTask is not null)
            {
                await Task.WhenAny(_ttlCleanupTask, Task.Delay(TimeSpan.FromSeconds(1), CancellationToken.None));
            }
        }
        catch (Exception ex)
        {
            _logger.Error("Error during graceful shutdown. {0}", ex.Message);
        }
        finally
        {
            _cts.Dispose();
        }
    }

    public void Dispose()
    {
        _cts?.Dispose();
    }
}
