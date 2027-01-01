using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary>What the passkey operations share: the policy, who's asking, and their stored passkeys.</summary>
public sealed partial class Passkeys(
    SessionResolver sessions, IPasskeyStore store, Authenticators authenticators, IOptionsMonitor<PasskeyPolicy> policy, TimeProvider timeProvider,
    ILogger<Passkeys> logger)
{
    /// <summary>The "Every time" flow adding a passkey makes: from the challenge to the answer, one confirm.</summary>
    public const string AddFlow = "passkey-add";

    public const int MaxPerAccount = 10;

    /// <summary>One change at a time, so two of them can't overwrite each other's.</summary>
    public SemaphoreSlim Gate { get; } = new(1, 1);

    public IPasskeyStore Store => store;

    public DateTimeOffset Now => timeProvider.GetUtcNow();

    /// <summary>The policy, or null when the section can't be used.</summary>
    public PasskeyPolicy? Policy => policy.CurrentOrNull();

    /// <summary>Whoever is signed in, when passkeys are on and, for a change, the sign-in is recent enough.</summary>
    /// <param name="change">What is being done, for the event log; null for reading.</param>
    /// <param name="first">
    /// Checked once the person is known and before the confirm, so a step that can't succeed anyway (a challenge that expired
    /// or was used) says so rather than asking for a confirm first. Null to go on.
    /// </param>
    public async Task<(PasskeyCaller? Caller, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string? change, CancellationToken cancellationToken, Func<string, Guid, BrokerResponse?>? first = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (null, SessionResolver.InvalidSession(request));
        }

        var name = resolved.Account.SamAccountName;
        if (Policy is not { Site: { } site } current)
        {
            return (null, Refuse(request, change, name, "passkeys are turned off or their settings can't be used", PasskeyErrorCodes.Disabled, "Passkeys aren't turned on here."));
        }

        // Passkeys are kept by objectGUID: an SID or a name can come to mean someone else.
        if ((resolved.Account.ObjectGuid ?? resolved.Ticket.ObjectGuid) is not { } user || user == Guid.Empty)
        {
            return (null, Refuse(request, change, name, "the account's objectGUID isn't known", PasskeyErrorCodes.Unavailable, UnavailableMessage));
        }

        if (first?.Invoke(name, user) is { } early)
        {
            return (null, early);
        }

        var until = resolved.Ticket.RecentSignInUntil(ConfirmGroup.AccountSecurity, current.ChangeMaxSignInAge);
        var allowed = until is { } limit && Now <= limit ? until : null;
        // A change uses the confirm up under Every time (one per action; adding one is a single flow, AddFlow).
        if (change is not null && (allowed is null || !resolved.Ticket.IsRecentSignIn(ConfirmGroup.AccountSecurity, current.ChangeMaxSignInAge, Now)))
        {
            return (null, Refuse(request, change, name, "the sign-in is older than the policy allows for this",
                PasskeyErrorCodes.ReauthenticationRequired, "For your security, sign in again before changing your passkeys."));
        }

        return (new PasskeyCaller(resolved, user, site, allowed), null);
    }

    public BrokerResponse Refuse(BrokerRequest request, string? change, string account, string reason, string code, string message)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (change is not null)
        {
            LogRefused(logger, change, account, reason);
        }

        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>Their passkeys, or null (and the reason logged) when they can't be read.</summary>
    public Task<IReadOnlyList<Passkey>?> ReadAsync(PasskeyCaller caller, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return ReadAsync(caller.User, caller.Session.Account.SamAccountName, cancellationToken);
    }

    /// <summary>Someone's passkeys by objectGUID, or null (and the reason logged) when they can't be read.</summary>
    public async Task<IReadOnlyList<Passkey>?> ReadAsync(Guid user, string account, CancellationToken cancellationToken)
    {
        try
        {
            return await store.ReadAsync(user, cancellationToken);
        }
#pragma warning disable CA1031 // A store that can't be read is never taken for "no passkeys".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, account, OwnFiles);
            return null;
        }
    }

    /// <summary>
    /// Adds one passkey to the caller's list as it is now (<see cref="IPasskeyStore.AddAsync"/>): the list afterwards, or null
    /// (and the reason logged) when it couldn't be saved. A passkey that can't be added throws <see cref="PasskeyIdTakenException"/>.
    /// </summary>
    /// <param name="requireEmpty">A session without a second factor may only add the account's first (see <see cref="RequireSecondFactorAsync"/>).</param>
    public async Task<IReadOnlyList<Passkey>?> AddAsync(PasskeyCaller caller, Passkey passkey, bool requireEmpty, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        try
        {
            return await store.AddAsync(caller.User, passkey, MaxPerAccount, requireEmpty, cancellationToken);
        }
        catch (Exception ex) when (ex is PasskeyIdTakenException or PasskeyListNotEmptyException)
        {
            throw;
        }
        catch (PasskeyLookupException ex)
        {
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName, LookupFailed(ex));
            return null;
        }
        catch (PasskeyFileUnreadableException ex)
        {
            // Not this person's: name the account whose file it is, so that's the one an admin resets.
            LogOtherUnreadable(logger, ex, ex.Owner, ex.File ?? "(unknown)");
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName,
                $"another account's passkeys (objectGUID {ex.Owner:D}, event 7811) couldn't be read; reset that account's passkeys");
            return null;
        }
#pragma warning disable CA1031 // Any failure to save is reported to the person and logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName, OwnFiles);
            return null;
        }
    }

    /// <summary>
    /// Removes one of the caller's passkeys, the one that was checked (<paramref name="checkedOne"/>), from their list as it is
    /// now: the list afterwards, or null (logged) when it couldn't be. <see cref="PasskeyChangedException"/> when it was added
    /// again meanwhile, so what was checked isn't what's there.
    /// </summary>
    public async Task<IReadOnlyList<Passkey>?> RemoveAsync(PasskeyCaller caller, Passkey checkedOne, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(checkedOne);
        try
        {
            return await store.RemoveAsync(caller.User, checkedOne, cancellationToken);
        }
        catch (PasskeyChangedException)
        {
            throw;
        }
#pragma warning disable CA1031 // Any failure to save is reported to the person and logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName, OwnFiles);
            return null;
        }
    }

    /// <summary>Whether anyone has a passkey with this credential ID, or null (and the reason logged) when that can't be read.</summary>
    public async Task<bool?> IsTakenAsync(string credentialId, string account, CancellationToken cancellationToken)
    {
        try
        {
            return await store.IsTakenAsync(credentialId, cancellationToken);
        }
        catch (PasskeyLookupException ex)
        {
            LogStoreFailed(logger, ex, account, LookupFailed(ex));
            return null;
        }
#pragma warning disable CA1031 // A lookup that can't be answered is never taken for "not there".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, account, "the check that no one else has this credential ID failed");
            return null;
        }
    }

    /// <summary>Whether passkeys are on: people may add them, and part 2 uses them at sign-in.</summary>
    public bool Enabled => Policy is { Enabled: true };

    /// <summary>
    /// How many passkeys someone has, for an admin or the helpdesk; -1 when they can't be read (removing them repairs that).
    /// Stored ones count with passkeys turned off too, since turning them on again would bring them back.
    /// </summary>
    public async Task<int> CountAsync(Guid user, string account, CancellationToken cancellationToken) =>
        user == Guid.Empty ? 0 : await ReadAsync(user, account, cancellationToken) is { } stored ? stored.Count : -1;

    /// <summary>
    /// Removes every passkey of someone, for an admin or the helpdesk (a lost phone or a stolen security key), with passkeys on
    /// or off. How many were removed (-1 for a file that couldn't be read, now gone), or null (and the reason logged) when
    /// they couldn't be removed.
    /// </summary>
    public async Task<int?> RemoveAllAsync(Guid user, string account, CancellationToken cancellationToken)
    {
        if (user == Guid.Empty)
        {
            return null;
        }

        await Gate.WaitAsync(cancellationToken);
        try
        {
            var count = await ReadAsync(user, account, cancellationToken) is { } stored ? stored.Count : -1;
            if (count != 0)
            {
                await store.WriteAsync(user, [], cancellationToken);
            }

            return count;
        }
#pragma warning disable CA1031 // Any failure to save is reported to whoever asked, and logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, account, OwnFiles);
            return null;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>
    /// A passkey is a lasting way in, so an account that already has a second factor (an authenticator app or a passkey) only
    /// gets another from a session that proved one. An account with none yet may add its first, as with authenticator setup.
    /// Null to go on.
    /// </summary>
    public async Task<BrokerResponse?> RequireSecondFactorAsync(
        BrokerRequest request, PasskeyCaller caller, IReadOnlyList<Passkey> stored, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(stored);
        if (caller.Session.Ticket.HasMfa)
        {
            return null;
        }

        var account = caller.Session.Account;
        bool hasAuthenticator;
        try
        {
            hasAuthenticator = authenticators.Policy.Enabled && (await authenticators.ReadWithoutSecretAsync(account, cancellationToken)).IsSet;
        }
#pragma warning disable CA1031 // Not knowing is never taken for "no authenticator".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, account.SamAccountName, OwnFiles);
            return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, UnavailableMessage);
        }

        if (!hasAuthenticator && stored.Count == 0)
        {
            return null;
        }

        return Refuse(request, "add", account.SamAccountName, "the account has a second factor and this session didn't prove one",
            PasskeyErrorCodes.SecondFactorRequired,
            hasAuthenticator
                ? "Adding a passkey needs a sign-in with your authenticator app. Sign out, then sign in with your password and the code."
                : "You can't add another passkey yet: that needs a second step at sign-in. Set up an authenticator app first; then a passkey can stand in for its code.");
    }

    /// <summary>
    /// Whether a passkey may stand in for the authenticator code at sign-in: made for this site, from a session that proved a
    /// second factor. One added with only a password (an account's first, before it had a code) never does: whoever had just
    /// the password could have added it, so it would add nothing to the password.
    /// </summary>
    public static bool CountsAtSignIn(Passkey passkey, PasskeySite site)
    {
        ArgumentNullException.ThrowIfNull(passkey);
        ArgumentNullException.ThrowIfNull(site);
        return passkey.AddedWithSecondFactor && passkey.SiteId == site.Id;
    }

    /// <summary>
    /// The passkeys that may finish a sign-in for <paramref name="account"/>, with the site; null while passkeys are off, the
    /// account has no objectGUID, or they can't be read (logged). Not being able to read them only takes the passkey away:
    /// the code still works.
    /// </summary>
    public async Task<(PasskeySite Site, IReadOnlyList<Passkey> Usable)?> ForSignInAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (Policy is not { Site: { } site } || account.ObjectGuid is not { } user || user == Guid.Empty ||
            await ReadAsync(user, account.SamAccountName, cancellationToken) is not { } stored)
        {
            return null;
        }

        return (site, [.. stored.Where(passkey => CountsAtSignIn(passkey, site))]);
    }

    /// <summary>Stores what a sign-in learned about a passkey (its counter, backup state and last use). False when it couldn't be saved.</summary>
    public async Task<bool> RecordUseAsync(DirectoryAccount account, Passkey used, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(used);
        if (account.ObjectGuid is not { } user)
        {
            return false;
        }

        await Gate.WaitAsync(cancellationToken);
        try
        {
            // Applied to the list as it is now: a passkey removed meanwhile (here or by another broker) is never brought back.
            return await store.RecordUseAsync(user, used, cancellationToken);
        }
#pragma warning disable CA1031 // The sign-in already checked out; a counter that couldn't be saved is logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, account.SamAccountName, OwnFiles);
            return false;
        }
        finally
        {
            Gate.Release();
        }
    }

    public static PasskeyStatus Status(PasskeyCaller caller, IReadOnlyList<Passkey> passkeys)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return new PasskeyStatus(
            true,
            [.. passkeys.OrderBy(passkey => passkey.CreatedAt)
                .Select(passkey => new PasskeyItem(
                    passkey.Id, passkey.Name, passkey.CreatedAt, passkey.LastUsedAt, passkey.BackupEligible, passkey.SiteId == caller.Site.Id,
                    CountsAtSignIn(passkey, caller.Site)))],
            caller.ChangesAllowedUntil);
    }

    public const string UnavailableMessage = "Your passkeys can't be read or saved right now. Try again, or ask your administrator for help.";

    [LoggerMessage(EventId = 7802, Level = LogLevel.Warning, Message = "Passkey change ({Change}) refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string change, string account, string reason);

    // What 7803 says went wrong when it was the account's own passkeys.
    private const string OwnFiles = "their passkeys couldn't be read or saved";

    // What 7803 says when the store-wide check of credential IDs couldn't get at a file: not this account's, and nothing known
    // wrong with its content, so no reset is called for.
    private static string LookupFailed(PasskeyLookupException ex) =>
        $"the check that no one else has this credential ID couldn't read {ex.File ?? "the passkey folder"} (locked or access denied)";

    [LoggerMessage(EventId = 7803, Level = LogLevel.Error, Message = "A passkey change for {Account} failed: {Problem}.")]
    private static partial void LogStoreFailed(ILogger logger, Exception exception, string account, string problem);

    [LoggerMessage(EventId = 7811, Level = LogLevel.Error,
        Message = "The stored passkeys of the account with objectGUID {Owner} ({File}) can't be read or decrypted, so no one can add a passkey until they're readable again. Reset that account's passkeys (Admin console or helpdesk) to put it right.")]
    private static partial void LogOtherUnreadable(ILogger logger, Exception exception, Guid owner, string file);
}

/// <summary>The signed-in person asking about their passkeys.</summary>
/// <param name="User">Their objectGUID, which their passkeys are kept by.</param>
public sealed record PasskeyCaller(ResolvedSession Session, Guid User, PasskeySite Site, DateTimeOffset? ChangesAllowedUntil);
