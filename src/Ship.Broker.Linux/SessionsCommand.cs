using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Linux;

/// <summary><c>ship-broker sessions rotate-key</c>: a new session key; sessions signed before keep working until they expire.</summary>
internal static class SessionsCommand
{
    public static Task<int> RotateKeyAsync(BrokerFolder folder, TextWriter output, TextWriter error)
    {
        SessionsPolicy sessions;
        try
        {
            // Read exactly the way the broker reads it (an unknown section or a null anywhere makes it unusable too), so both
            // agree on whether the key file is in use.
            using var policyFile = BrokerPolicyFile.For(folder);
            var document = new BrokerPolicyDocument(policyFile);
            if (document.Problem is { } problem)
            {
                throw new InvalidOperationException($"{policyFile.Path} can't be read: {problem}");
            }

            using var services = new ServiceCollection().AddShipBrokerCore(document).BuildServiceProvider();
            sessions = services.GetRequiredService<IOptionsMonitor<SessionsPolicy>>().CurrentValue;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            error.WriteLine($"{ex.Message} The broker keeps the session key in memory only until it's fixed; restart the broker to sign everyone out.");
            return Task.FromResult(1);
        }

        if (!sessions.PersistentKey)
        {
            error.WriteLine("Sessions:PersistentKey is false in policy.json, so the session key is kept in memory only. Restart the broker to sign everyone out.");
            return Task.FromResult(1);
        }

        var storage = LinuxBrokerServices.TicketKeyStorage(folder);
        bool kept;
        try
        {
            kept = new TicketKeyFile(storage, TimeProvider.System, NullLogger<TicketKeyFile>.Instance).Rotate();
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            error.WriteLine($"The session key wasn't rotated: {ex.Message}");
            return Task.FromResult(2);
        }

        var seconds = (int)TicketKeyFile.RecheckInterval.TotalSeconds;
        output.WriteLine(kept
            ? $"Rotated {storage.Path}. The broker uses the new key within {seconds} seconds; sessions signed before keep working until they expire (at most {SessionTicketService.Lifetime.TotalHours:0} hours)."
            : $"There was no session key yet, so {storage.Path} was created. Everyone signed in before signs in again.");
        if (kept)
        {
            output.WriteLine("Running it again drops the previous key too, which signs everyone out.");
        }

        output.WriteLine("If the broker logged event 5234 when it last started, it keeps its key in memory and doesn't use this file: restart it instead.");
        return Task.FromResult(0);
    }
}
