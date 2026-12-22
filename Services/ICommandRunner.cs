using System.Diagnostics;

namespace Sherrif.Services;

/// <summary>Result of an external process invocation.</summary>
public sealed record CommandResult(int ExitCode, string StandardOutput, string StandardError)
{
    public bool Success => ExitCode == 0;
}

/// <summary>Executes external commands (mv, chmod, iptables) via <see cref="Process"/> and captures output.</summary>
public interface ICommandRunner
{
    Task<CommandResult> RunAsync(string fileName, IEnumerable<string> arguments, bool supressOutput = false, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real command runner: spawns the process, captures stdout/stderr, returns the
/// exit code. Copied from Jailer's ProcessCommandRunner so the Tester can
/// substitute a fake that records invocations instead of executing them.
/// </summary>
public sealed class ProcessCommandRunner : ICommandRunner
{
    private readonly ILogger _logger = Log.ForContext<ProcessCommandRunner>();

    public async Task<CommandResult> RunAsync(string fileName, IEnumerable<string> arguments, bool supressOutput = false, CancellationToken cancellationToken = default)
    {
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                }
            };

            foreach (var arg in arguments)
            {
                process.StartInfo.ArgumentList.Add(arg);
            }

            if (!process.Start())
            {
                return new CommandResult(-1, string.Empty, $"Failed to start '{fileName}'.");
            }

            var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            var stdout = await stdoutTask;
            var stderr = await stderrTask;

            if (process.ExitCode != 0 && !supressOutput)
            {
                _logger.Warning("Command '{0} {1}' failed (exit {2}): {3}", fileName, string.Join(' ', arguments), process.ExitCode, stderr.Trim());
            }

            return new CommandResult(process.ExitCode, stdout, stderr);
        }
        catch (Exception ex)
        {
            _logger.Error("Failed to execute '{0}' with ex {1}.", fileName, ex);
            throw;
        }
    }
}
