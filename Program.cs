using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sherrif.Services;
using Microsoft.Extensions.Hosting;
using Sherrif;
using Sherrif.Models;

var logger = new Logger(null);

try
{
    logger.Information("Starting Sherrif application...");

    // Load behavior rules with a source-generated (trim-safe) serializer instead of
    // reflection-based configuration binding, which the trimmer silently breaks.
    var configPath = Path.Combine(AppContext.BaseDirectory, "sherrif.json");
    logger.Information("Loading configuration from {0}", configPath);

    SherrifOptions options;
    try
    {
        options = JsonSerializer.Deserialize(File.ReadAllText(configPath), SherrifJsonContext.Default.SherrifOptions)
                  ?? throw new InvalidDataException("sherrif.json deserialized to null.");
    }
    catch (FileNotFoundException) when (!File.Exists(configPath))
    {
        logger.Error("Configuration file not found: {0}", configPath);
        return 1;
    }

    options.Validate();

    if (options.Rules is { Count: 0 })
    {
        logger.Warning("No behavior rules configured in {0}.", configPath);
    }

    logger.Information("Loaded {0} rule(s). dryRun={1}", options.Rules.Count, options.DryRun);

    var builder = new HostBuilder()
        .ConfigureServices((hostContext, services) =>
        {
            services.AddSingleton(options);
            services.AddSingleton<IOptions<SherrifOptions>>(new OptionsWrapper<SherrifOptions>(options));
            services.AddSingleton<IHostedService, HostService>();
        });

    await builder.RunConsoleAsync();
}
catch (Exception ex)
{
    logger.Error("Application terminated unexpectedly {0}", ex);
    return 1;
}

return 0;
