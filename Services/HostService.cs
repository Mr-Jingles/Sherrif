using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Sherrif.Models;

namespace Sherrif.Services;

/// <summary>
/// Orchestrator (Jailer's HostService pattern): wires the event sources, the
/// behavior engine, and the response service manually — no DI graph beyond
/// the options wrapper — then starts/stops them with a 5 s graceful shutdown
/// budget.
///
/// Pipeline: <c>IEventSource.EventEmitted → BehaviorEngine.Process → Alert →
/// IResponseService</c> — exactly like Jailer's
/// <c>LogMonitorService.ViolationDetected → HostService.JailIpAsync → IptablesService</c>.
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

        // Manual wiring (Jailer pattern): every type reachable from this
        // constructor stays alive under trimming.
        _engine = new BehaviorEngine(_options);
        _response = response ?? new ResponseService(new LinuxProcessKiller(), new ProcessCommandRunner(), _options);

        if (sources is not null)
        {
            _sources.AddRange(sources);
        }
        else
        {
            _sources.Add(new ProcessMonitorService(_options));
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
        // must not block it (same reasoning as Jailer's ViolationDetected).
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
        _logger.Information("Finished Start up");
        return Task.CompletedTask;
    }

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
