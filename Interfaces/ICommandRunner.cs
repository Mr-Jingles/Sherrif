using Sherrif.Services;

namespace Sherrif.Interfaces
{

    /// <summary>Executes external commands (mv, chmod, iptables) via <see cref="Process"/> and captures output.</summary>
    public interface ICommandRunner
    {
        Task<CommandResult> RunAsync(string fileName, IEnumerable<string> arguments, bool supressOutput = false, CancellationToken cancellationToken = default);
    }

}
