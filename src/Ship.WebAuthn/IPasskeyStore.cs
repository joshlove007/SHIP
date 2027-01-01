namespace Ship.WebAuthn;

/// <summary>Keeps each person's passkeys, by an ID that never changes or gets reused.</summary>
public interface IPasskeyStore
{
    /// <summary>The person's passkeys, or none. Throws when what's stored can't be read, so it's never taken for none.</summary>
    Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces them; an empty list removes what's stored. A credential ID is unique across everyone: one that another person
    /// already has is refused with <see cref="PasskeyIdTakenException"/>, checked and saved in one step.
    /// </summary>
    Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken);

    /// <summary>Whether anyone, this person included, already has a passkey with this credential ID.</summary>
    Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken);
}

/// <summary>A passkey's credential ID that someone already has. The message never says who.</summary>
public sealed class PasskeyIdTakenException : Exception
{
    public PasskeyIdTakenException()
        : base("That passkey is already registered.")
    {
    }

    public PasskeyIdTakenException(string message)
        : base(message)
    {
    }

    public PasskeyIdTakenException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

/// <summary>Passkeys kept only as long as the process runs. For tests and hosts with nowhere to keep them.</summary>
public sealed class InMemoryPasskeyStore : IPasskeyStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, IReadOnlyList<Passkey>> _users = [];

    public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(_users.TryGetValue(user, out var passkeys) ? passkeys : []);
        }
    }

    public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkeys);
        lock (_gate)
        {
            if (passkeys.Any(passkey => _users.Any(other => other.Key != user && other.Value.Any(taken => taken.Id == passkey.Id))))
            {
                throw new PasskeyIdTakenException();
            }

            if (passkeys.Count == 0)
            {
                _users.Remove(user);
            }
            else
            {
                _users[user] = [.. passkeys];
            }
        }

        return Task.CompletedTask;
    }

    public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(_users.Values.Any(passkeys => passkeys.Any(passkey => passkey.Id == credentialId)));
        }
    }
}
