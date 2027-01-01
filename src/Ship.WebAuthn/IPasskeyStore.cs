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

    /// <summary>
    /// Adds one passkey to the person's list as it is at that moment, in one step with the check: refused with
    /// <see cref="PasskeyIdTakenException"/> when anyone (this person included) has its credential ID, or the person already has
    /// <paramref name="maxPerAccount"/>. The person's list afterwards.
    /// </summary>
    /// <param name="requireEmpty">Only if the person has none yet (a first passkey from a password-only sign-in): otherwise
    /// <see cref="PasskeyListNotEmptyException"/>.</param>
    Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken);

    /// <summary>Removes one passkey from the person's list as it is now, in one step. The list afterwards.</summary>
    Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, string credentialId, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces one passkey with what a sign-in learned about it (counter, backup state, last use), in the list as it is now.
    /// False, changing nothing, when it's gone: it's never brought back.
    /// </summary>
    Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken);

    /// <summary>Whether anyone, this person included, already has a passkey with this credential ID.</summary>
    Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken);
}

/// <summary>One person's stored passkeys can't be read or decrypted, so no one's new passkey can be checked against them.</summary>
public sealed class PasskeyFileUnreadableException : IOException
{
    public PasskeyFileUnreadableException()
        : base("A stored passkey file can't be read.")
    {
    }

    public PasskeyFileUnreadableException(string message)
        : base(message)
    {
    }

    public PasskeyFileUnreadableException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public PasskeyFileUnreadableException(Guid owner, Exception inner)
        : base("The stored passkeys of another account can't be read, so it isn't known which IDs they hold.", inner) => Owner = owner;

    /// <summary>The objectGUID of the account whose file it is: resetting its passkeys puts it right.</summary>
    public Guid Owner { get; }
}

/// <summary>The person already has a passkey, and this one was only to be their first.</summary>
public sealed class PasskeyListNotEmptyException : Exception
{
    public PasskeyListNotEmptyException()
        : base("The account already has a passkey.")
    {
    }

    public PasskeyListNotEmptyException(string message)
        : base(message)
    {
    }

    public PasskeyListNotEmptyException(string message, Exception inner)
        : base(message, inner)
    {
    }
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

    public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, string credentialId, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            var own = _users.TryGetValue(user, out var passkeys) ? passkeys : [];
            IReadOnlyList<Passkey> rest = [.. own.Where(passkey => passkey.Id != credentialId)];
            if (rest.Count == 0)
            {
                _users.Remove(user);
            }
            else
            {
                _users[user] = rest;
            }

            return Task.FromResult(rest);
        }
    }

    public Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(used);
        lock (_gate)
        {
            if (!_users.TryGetValue(user, out var own) || !own.Any(passkey => passkey.Id == used.Id))
            {
                return Task.FromResult(false);
            }

            _users[user] = [.. own.Select(passkey => passkey.Id == used.Id ? used : passkey)];
            return Task.FromResult(true);
        }
    }

    public Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkey);
        lock (_gate)
        {
            var own = _users.TryGetValue(user, out var passkeys) ? passkeys : [];
            if (requireEmpty && own.Count > 0)
            {
                throw new PasskeyListNotEmptyException();
            }

            if (own.Count >= maxPerAccount || _users.Values.Any(list => list.Any(existing => existing.Id == passkey.Id)))
            {
                throw new PasskeyIdTakenException();
            }

            IReadOnlyList<Passkey> all = [.. own, passkey];
            _users[user] = all;
            return Task.FromResult(all);
        }
    }

    public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(_users.Values.Any(passkeys => passkeys.Any(passkey => passkey.Id == credentialId)));
        }
    }
}
