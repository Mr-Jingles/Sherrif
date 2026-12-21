using Microsoft.Extensions.Hosting;
using Sherrif.Models;

namespace Sherrif.Services
{
    public class HostService : IHostedService, IDisposable
    {
        private readonly ILogger _logger;
        private readonly SherrifOptions _options;
        private CancellationTokenSource? _cts;
        private Task? _backgroundTask;

        public HostService(Microsoft.Extensions.Options.IOptions<SherrifOptions> options)
        {
            _logger = Log.ForContext<HostService>();
            _options = options.Value;
        }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            _logger.Information("Starting up...");

            _cts = new CancellationTokenSource();

            // Start the background loop in a separate task so we don't block startup
            _backgroundTask = RunMainLoopAsync(_cts.Token);
            _logger.Information("Finished Start up");
            return Task.CompletedTask;
        }

        private async Task RunMainLoopAsync(CancellationToken ct)
        {
            // Phase 1: skeleton loop. Event sources (process, file, network) are
            // wired in later phases; for now this just proves the timer + shutdown
            // machinery works.
            using var pollTimer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.PollIntervalMs));

            try
            {
                while (await pollTimer.WaitForNextTickAsync(ct))
                {
                    // TODO(Phase 2): poll /proc for new processes.
                    // TODO(Phase 3): inotify file events.
                    // TODO(Phase 4): /proc/net socket polling.
                }
            }
            catch (OperationCanceledException)
            {
                _logger.Debug("Main loop cancelled.");
            }
        }

        public async Task StopAsync(CancellationToken cancellationToken)
        {
            _logger.Information("Stopping service...");

            if (_cts != null)
            {
                _cts.Cancel();
                try
                {
                    // Wait for the background task to complete gracefully
                    if (_backgroundTask != null)
                    {
                        await Task.WhenAny(_backgroundTask, Task.Delay(TimeSpan.FromSeconds(5), cancellationToken));
                    }
                }
                catch (Exception ex)
                {
                    _logger.Error("Error during graceful shutdown. {0}", ex);
                }
                finally
                {
                    _cts.Dispose();
                }
            }
        }

        public void Dispose()
        {
            _cts?.Dispose();
        }
    }
}
