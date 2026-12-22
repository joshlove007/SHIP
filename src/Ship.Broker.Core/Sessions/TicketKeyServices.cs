using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Sessions;

public static partial class TicketKeyServices
{
    /// <summary>
    /// Session tickets signed with the key in <paramref name="storage"/> (<see cref="TicketKeyFile"/>), unless the policy says
    /// <c>Sessions:PersistentKey</c> is false (then the key lives in memory and the file is removed) or the policy can't be read
    /// (then in memory for this run, the file left alone). Register before the broker core, which otherwise keeps it in memory.
    /// </summary>
    public static IServiceCollection AddTicketKeyFile(this IServiceCollection services, TicketKeyFileStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        return services.AddSingleton<ITicketKey>(provider => Create(provider, storage));
    }

    private static ITicketKey Create(IServiceProvider provider, TicketKeyFileStorage storage)
    {
        var logger = provider.GetRequiredService<ILogger<TicketKeyFile>>();
        SessionsPolicy policy;
        try
        {
            policy = provider.GetRequiredService<IOptionsMonitor<SessionsPolicy>>().CurrentValue;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            // Memory only is the stricter choice: no key is written that the policy may have asked not to keep.
            LogMemoryOnly(logger, $"the Sessions settings in policy.json can't be used ({ex.Message}); {storage.Path} was left as it is");
            return new EphemeralTicketKey();
        }

        if (policy.PersistentKey)
        {
            return new TicketKeyFile(storage, provider.GetRequiredService<TimeProvider>(), logger);
        }

        string removed;
        try
        {
            removed = File.Exists(storage.Path) ? $"{storage.Path} was removed" : "there is no key file";
            File.Delete(storage.Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            removed = $"{storage.Path} couldn't be removed ({ex.Message}), but it isn't used";
        }

        LogMemoryOnly(logger, $"Sessions:PersistentKey is false; {removed}");
        return new EphemeralTicketKey();
    }

    [LoggerMessage(EventId = 5234, Level = LogLevel.Warning, Message = "Session tickets are signed with a key kept in memory only, so restarting signs everyone out: {Reason}.")]
    private static partial void LogMemoryOnly(ILogger logger, string reason);
}
