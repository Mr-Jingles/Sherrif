using Sherrif.Models;

namespace Sherrif.Interfaces
{
    /// <summary>
    /// The actions Sherrif can take when a rule fires. Every method is
    /// dry-run aware: with <c>dryRun: true</c> the action is logged instead of
    /// executed, which is what makes rollout safe.
    /// </summary>
    public interface IResponseService
    {
        /// <summary>Kills <paramref name="pid"/> (SIGTERM, then SIGKILL after the grace period).</summary>
        Task<bool> KillAsync(int pid, CancellationToken cancellationToken = default);

        /// <summary>
        /// Quarantines <paramref name="path"/>: moves it under
        /// <c>quarantineDir/&lt;timestamp&gt;/</c> and <c>chmod 000</c>s it, preserving evidence.
        /// </summary>
        Task<bool> QuarantineAsync(string path, CancellationToken cancellationToken = default);

        /// <summary>
        /// Blocks <paramref name="ip"/> with iptables (a <c>sherrif:&lt;ip&gt;</c>-commented DROP rule inserted at the top of the chain).
        /// </summary>
        Task<bool> NetBlockAsync(string ip, CancellationToken cancellationToken = default);

        /// <summary>Records an alert (structured log line; JSONL sink lands in Phase 5).</summary>
        Task AlertAsync(Alert alert, CancellationToken cancellationToken = default);
    }
}
