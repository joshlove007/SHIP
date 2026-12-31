using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary>What the passkey operations share: the policy, who's asking, and their stored passkeys.</summary>
public sealed partial class Passkeys(
    SessionResolver sessions, IPasskeyStore store, IOptionsMonitor<PasskeyPolicy> policy, TimeProvider timeProvider, ILogger<Passkeys> logger)
{
    public const int MaxPerAccount = 10;

    /// <summary>One change at a time, so two of them can't overwrite each other's.</summary>
    public SemaphoreSlim Gate { get; } = new(1, 1);

    public IPasskeyStore Store => store;

    public DateTimeOffset Now => timeProvider.GetUtcNow();

    /// <summary>The policy, or null when the section can't be used.</summary>
    public PasskeyPolicy? Policy => policy.CurrentOrNull();

    /// <summary>Whoever is signed in, when passkeys are on and, for a change, the sign-in is recent enough.</summary>
    /// <param name="change">What is being done, for the event log; null for reading.</param>
    public async Task<(PasskeyCaller? Caller, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string? change, CancellationToken cancellationToken)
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

        var until = resolved.Ticket.RecentSignInUntil(ConfirmGroup.AccountSecurity, current.ChangeMaxSignInAge);
        var allowed = until is { } limit && Now <= limit ? until : null;
        if (change is not null && allowed is null)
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
    public async Task<IReadOnlyList<Passkey>?> ReadAsync(PasskeyCaller caller, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        try
        {
            return await store.ReadAsync(caller.User, cancellationToken);
        }
#pragma warning disable CA1031 // A store that can't be read is never taken for "no passkeys".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName);
            return null;
        }
    }

    /// <summary>False (and the reason logged) when they couldn't be saved.</summary>
    public async Task<bool> WriteAsync(PasskeyCaller caller, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        try
        {
            await store.WriteAsync(caller.User, passkeys, cancellationToken);
            return true;
        }
#pragma warning disable CA1031 // Any failure to save is reported to the person and logged.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(logger, ex, caller.Session.Account.SamAccountName);
            return false;
        }
    }

    public static PasskeyStatus Status(PasskeyCaller caller, IReadOnlyList<Passkey> passkeys)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return new PasskeyStatus(
            true,
            [.. passkeys.OrderBy(passkey => passkey.CreatedAt)
                .Select(passkey => new PasskeyItem(passkey.Id, passkey.Name, passkey.CreatedAt, passkey.LastUsedAt, passkey.BackupEligible, passkey.SiteId == caller.Site.Id))],
            caller.ChangesAllowedUntil);
    }

    public const string UnavailableMessage = "Your passkeys can't be read or saved right now. Try again, or ask your administrator for help.";

    [LoggerMessage(EventId = 7802, Level = LogLevel.Warning, Message = "Passkey change ({Change}) refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string change, string account, string reason);

    [LoggerMessage(EventId = 7803, Level = LogLevel.Error, Message = "The passkeys of {Account} couldn't be read or saved.")]
    private static partial void LogStoreFailed(ILogger logger, Exception exception, string account);
}

/// <summary>The signed-in person asking about their passkeys.</summary>
/// <param name="User">Their objectGUID, which their passkeys are kept by.</param>
public sealed record PasskeyCaller(ResolvedSession Session, Guid User, PasskeySite Site, DateTimeOffset? ChangesAllowedUntil);
