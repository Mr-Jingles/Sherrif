using Sherrif.Models;

namespace Sherrif.Interfaces;

/// <summary>
/// Common shape for every event source (process, file, network). Sources are
/// dependency-free and emit typed events; the BehaviorEngine consumes them.
/// eBPF/auditd sources can be added later behind this same interface without
/// touching the engine.
/// </summary>
public interface IEventSource
{
    /// <summary>Raised for every observed event. Subscribers must not block the source loop.</summary>
    event Action<SherrifEvent>? EventEmitted;

    Task StartAsync(CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken);
}
