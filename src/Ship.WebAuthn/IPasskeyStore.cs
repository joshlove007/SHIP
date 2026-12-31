namespace Ship.WebAuthn;

/// <summary>Keeps each person's passkeys, by an ID that never changes or gets reused.</summary>
public interface IPasskeyStore
{
    /// <summary>The person's passkeys, or none. Throws when what's stored can't be read, so it's never taken for none.</summary>
    Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken);

    /// <summary>Replaces them; an empty list removes what's stored.</summary>
    Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken);
}

/// <summary>Passkeys kept only as long as the process runs. For tests and hosts with nowhere to keep them.</summary>
public sealed class InMemoryPasskeyStore : IPasskeyStore
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, IReadOnlyList<Passkey>> _users = new();

    public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) =>
        Task.FromResult(_users.TryGetValue(user, out var passkeys) ? passkeys : []);

    public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkeys);
        if (passkeys.Count == 0)
        {
            _users.TryRemove(user, out _);
        }
        else
        {
            _users[user] = [.. passkeys];
        }

        return Task.CompletedTask;
    }
}
