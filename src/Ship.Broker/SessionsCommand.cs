using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core;
using Ship.Broker.Core.Sessions;

namespace Ship.Broker;

/// <summary><c>ship-broker sessions rotate-key</c>.</summary>
internal static class SessionsCommand
{
    public static async Task<int> RotateKeyAsync()
    {
        if (!await MailCommand.IsElevatedAsync())
        {
            return 1;
        }

        if (BrokerDataDirectory.Ensure())
        {
            await Console.Error.WriteLineAsync($"{BrokerDataDirectory.Path} could be changed by other users, so its contents were discarded. Pair the broker again.");
            return 1;
        }

        var (policy, error) = PolicyFile.Load();
        SessionsPolicy sessions;
        try
        {
            sessions = error is null
                ? BrokerPolicy.Read<SessionsPolicy>(policy, SessionsPolicy.SectionName)
                : throw new InvalidOperationException($"{PolicyFile.DefaultPath} can't be read: {error}");
        }
        catch (InvalidOperationException ex)
        {
            await Console.Error.WriteLineAsync($"{ex.Message} The broker keeps the session key in memory only until it's fixed; restart the SHIP Broker service to sign everyone out.");
            return 1;
        }

        if (!sessions.PersistentKey)
        {
            await Console.Error.WriteLineAsync("Sessions:PersistentKey is false in policy.json, so the session key is kept in memory only. Restart the SHIP Broker service to sign everyone out.");
            return 1;
        }

        bool kept;
        try
        {
            kept = new TicketKeyFile(BrokerTicketKey.Storage, TimeProvider.System, NullLogger<TicketKeyFile>.Instance).Rotate();
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            await Console.Error.WriteLineAsync($"The session key wasn't rotated: {ex.Message}");
            return 2;
        }

        var seconds = (int)TicketKeyFile.RecheckInterval.TotalSeconds;
        Console.WriteLine(kept
            ? $"Rotated {BrokerTicketKey.DefaultPath}. The service uses the new key within {seconds} seconds; sessions signed before keep working until they expire (at most {SessionTicketService.Lifetime.TotalHours:0} hours)."
            : $"There was no session key yet, so {BrokerTicketKey.DefaultPath} was created. Everyone signed in before signs in again.");
        if (kept)
        {
            Console.WriteLine("Running it again drops the previous key too, which signs everyone out.");
        }

        return 0;
    }
}
