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
    /// <paramref name="maxPerAccount"/>. The person already having this very one is checked first, so it's always that refusal.
    /// The person's list afterwards.
    /// </summary>
    /// <param name="requireEmpty">Only if the person has none yet (a first passkey from a password-only sign-in): otherwise
    /// <see cref="PasskeyListNotEmptyException"/>.</param>
    Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken);

    /// <summary>
    /// Removes one passkey from the person's list as it is now, in one step, but only the one that was checked: same ID, public
    /// key, site, second-factor mark and time added as <paramref name="checkedOne"/>. The list afterwards (already gone is fine). When that
    /// ID now holds something else (removed and added again meanwhile), nothing changes and <see cref="PasskeyChangedException"/>
    /// is thrown.
    /// </summary>
    Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, Passkey checkedOne, CancellationToken cancellationToken);

    /// <summary>
    /// Records what a sign-in learned about one passkey, in the list as it is now: only for the same one (same ID, public
    /// key and time added), and only its use (the counter and last use never go back; the backup state from the latest use). False, changing
    /// nothing, when it's gone or was added again meanwhile: it's never brought back.
    /// </summary>
    Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken);

    /// <summary>Whether anyone, this person included, already has a passkey with this credential ID.</summary>
    Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken);
}

/// <summary>How a sign-in's use is merged into the passkey as stored.</summary>
internal static class PasskeyUse
{
    /// <summary>The stored passkey with the use added, or null when <paramref name="used"/> isn't that passkey.</summary>
    public static Passkey? Merge(Passkey stored, Passkey used)
    {
        // The same enrollment too: one registered again since (same ID and key) has its own time.
        if (stored.Id != used.Id || !stored.PublicKey.AsSpan().SequenceEqual(used.PublicKey) || stored.CreatedAt != used.CreatedAt)
        {
            return null;
        }

        // Two sign-ins can finish in either order: the later one's backup state, and never a lower counter or older time.
        var later = (used.LastUsedAt ?? DateTimeOffset.MinValue) >= (stored.LastUsedAt ?? DateTimeOffset.MinValue);
        return stored with
        {
            SignCount = Math.Max(stored.SignCount, used.SignCount),
            LastUsedAt = later ? used.LastUsedAt : stored.LastUsedAt,
            BackedUp = later ? used.BackedUp : stored.BackedUp,
        };
    }

    /// <summary>Whether <paramref name="stored"/> is still the passkey that was checked, in everything a removal's check went by.</summary>
    public static bool SameAsChecked(Passkey stored, Passkey checkedOne) =>
        stored.Id == checkedOne.Id && stored.PublicKey.AsSpan().SequenceEqual(checkedOne.PublicKey) &&
        stored.AddedWithSecondFactor == checkedOne.AddedWithSecondFactor && stored.SiteId == checkedOne.SiteId &&
        stored.CreatedAt == checkedOne.CreatedAt;
}

/// <summary>
/// The store-wide check of credential IDs couldn't read the folder or one of its files (locked, access denied): nothing wrong
/// with the file's content is known, so it's a failure of the check, not of any one account.
/// </summary>
public sealed class PasskeyLookupException : IOException
{
    public PasskeyLookupException()
        : base("The stored passkeys couldn't be checked.")
    {
    }

    public PasskeyLookupException(string message)
        : base(message)
    {
    }

    public PasskeyLookupException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public PasskeyLookupException(string file, Exception inner, bool isFolder)
        : base($"Checking credential IDs couldn't read {(isFolder ? "the folder" : "the file")} {file}.", inner) => File = file;

    /// <summary>The file or folder that couldn't be read, for the log only.</summary>
    public string? File { get; }
}

/// <summary>The passkey was removed and added again since it was checked. Nothing was changed; read the list again.</summary>
public sealed class PasskeyChangedException : Exception
{
    public PasskeyChangedException()
        : base("That passkey changed meanwhile.")
    {
    }

    public PasskeyChangedException(string message)
        : base(message)
    {
    }

    public PasskeyChangedException(string message, Exception inner)
        : base(message, inner)
    {
    }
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

    public PasskeyFileUnreadableException(Guid owner, string file, Exception inner)
        : base($"The stored passkeys in {file} (another account's) can't be read, so it isn't known which IDs they hold.", inner) =>
        (Owner, File) = (owner, file);

    /// <summary>The objectGUID of the account whose file it is: resetting its passkeys puts it right.</summary>
    public Guid Owner { get; }

    /// <summary>The file's path, for the log only.</summary>
    public string? File { get; }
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

    public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, Passkey checkedOne, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(checkedOne);
        lock (_gate)
        {
            var own = _users.TryGetValue(user, out var passkeys) ? passkeys : [];
            if (own.Any(passkey => passkey.Id == checkedOne.Id && !PasskeyUse.SameAsChecked(passkey, checkedOne)))
            {
                throw new PasskeyChangedException();
            }

            IReadOnlyList<Passkey> rest = [.. own.Where(passkey => passkey.Id != checkedOne.Id)];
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
            if (!_users.TryGetValue(user, out var own) || !own.Any(passkey => PasskeyUse.Merge(passkey, used) is not null))
            {
                return Task.FromResult(false);
            }

            _users[user] = [.. own.Select(passkey => PasskeyUse.Merge(passkey, used) ?? passkey)];
            return Task.FromResult(true);
        }
    }

    public Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkey);
        lock (_gate)
        {
            var own = _users.TryGetValue(user, out var passkeys) ? passkeys : [];
            // The same one again is a duplicate whatever else is true, so it gets that answer.
            if (own.Any(existing => existing.Id == passkey.Id))
            {
                throw new PasskeyIdTakenException();
            }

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
