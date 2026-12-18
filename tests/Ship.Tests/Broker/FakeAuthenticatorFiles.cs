using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;

namespace Ship.Tests.Broker;

/// <summary>The broker's encrypted authenticator files (<see cref="AuthenticatorStorage.BrokerFiles"/>), in memory.</summary>
internal sealed class FakeAuthenticatorFiles : IAuthenticatorStore
{
    public System.Collections.Concurrent.ConcurrentDictionary<string, string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>When set, reading fails the way a broken file or disk would.</summary>
    public bool FailReads { get; set; }

    /// <summary>Makes reads slow, like a real disk or DC, so concurrent changes overlap.</summary>
    public TimeSpan ReadDelay { get; set; }

    public AuthenticatorStorage Storage => AuthenticatorStorage.BrokerFiles;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        if (ReadDelay > TimeSpan.Zero)
        {
            await Task.Delay(ReadDelay, cancellationToken);
        }

        return FailReads ? throw new IOException("The file couldn't be read.") : Files.TryGetValue(account.Sid, out var value) ? value : null;
    }

    public Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        if (value is null)
        {
            Files.TryRemove(account.Sid, out _);
        }
        else
        {
            Files[account.Sid] = value;
        }

        return Task.FromResult(AuthenticatorWriteOutcome.Written);
    }
}
