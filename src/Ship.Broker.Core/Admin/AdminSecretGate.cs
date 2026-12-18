using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The shared path of the LAPS and BitLocker operations: admin check, the computer read as the admin, the rules for showing
/// secrets (turned on in the policy, never for critical objects such as domain controllers, protected computers only when
/// the policy allows it, always a recent sign-in) and for changing them, and the audit events. Events name the admin, the
/// computer and the key ID, never a password.
/// </summary>
public sealed partial class AdminSecretGate(AdminGate gate, AdminObjects objects, IAdminSecretsDirectory secrets, TimeProvider timeProvider, ILogger<AdminSecretGate> logger)
{
    /// <summary>The most recovery keys read for one computer.</summary>
    public const int MaxKeys = 100;

    public enum Purpose
    {
        /// <summary>Expiry times and key IDs: no secret, the computer only has to be one the admin can read.</summary>
        Read,
        RevealLaps,
        RevealBitLocker,

        /// <summary>Expiring the LAPS password: the rules for changing any computer.</summary>
        Change,
    }

    public sealed record Entered(AdminSession? Admin, AdminObjectState? Computer, BrokerResponse? Refusal);

    internal static IReadOnlyList<string> KeyAttributes { get; } = ["objectGUID", "objectClass", "name", AdminSecretText.RecoveryGuid, "whenCreated"];

    public AdminPolicy Policy => gate.Policy;

    public AdminObjects Objects => objects;

    public IAdminSecretsDirectory Secrets => secrets;

    public DateTimeOffset Now => timeProvider.GetUtcNow();

    /// <summary>The admin behind the session, where groups, computers and OUs are offered; otherwise the refusal.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterConsoleAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        return objects.Unavailable(request, admin) is { } unavailable ? (null, unavailable) : (admin, null);
    }

    /// <summary>Checks the session, reads the computer as the admin and applies the rules for <paramref name="purpose"/>.</summary>
    public async Task<Entered> EnterAsync(BrokerRequest request, SessionRequest? session, AdminTarget target, string action, Purpose purpose, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(target);
        var (admin, refusal) = await EnterConsoleAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return new Entered(null, null, refusal);
        }

        var policy = Policy;
        if ((purpose == Purpose.RevealLaps && !policy.AllowLapsReveal) || (purpose == Purpose.RevealBitLocker && !policy.AllowBitLockerReveal))
        {
            return new Entered(admin, null, Refuse(request, admin, action, target.ToString(), AdminSecretErrorCodes.RevealDisabled,
                purpose == Purpose.RevealLaps ? "Showing LAPS passwords is turned off on this broker." : "Showing BitLocker recovery keys is turned off on this broker.",
                "turned off in the broker policy"));
        }

        if (await objects.ReadAsync(admin.Account, target, cancellationToken) is not { } state)
        {
            return new Entered(admin, null, Refuse(request, admin, action, target.ToString(), AdminErrorCodes.NotFound,
                "That object doesn't exist, or you can't see it.", "no such object, or not visible to the admin"));
        }

        if (state.Details.Summary.Kind != AdminObjectKind.Computer)
        {
            return new Entered(admin, state, Refuse(request, admin, action, state.Label, AdminErrorCodes.WrongKind, "That isn't a computer.", "not a computer"));
        }

        return purpose == Purpose.Read ? new Entered(admin, state, null) : new Entered(admin, state, Check(request, admin, state, action, purpose));
    }

    private BrokerResponse? Check(BrokerRequest request, AdminSession admin, AdminObjectState state, string action, Purpose purpose)
    {
        var policy = Policy;
        if (state.Details.IsCritical)
        {
            return Refuse(request, admin, action, state.Label, AdminErrorCodes.ProtectedAccount,
                "SHIP never shows or changes this for domain controllers and other objects critical to the domain.", "critical object (for example a domain controller)");
        }

        var isProtected = state.Details.Summary.IsProtected;
        if (isProtected && !policy.AllowProtectedAccounts)
        {
            return Refuse(request, admin, action, state.Label, AdminErrorCodes.ProtectedAccount,
                "Actions on protected accounts and computers are turned off on this broker.", "protected object (adminCount=1) and the policy doesn't allow it");
        }

        // Showing a secret always needs a recent sign-in; expiring the password only for protected computers, like other changes.
        var maxAge = purpose == Purpose.Change ? policy.ProtectedActionMaxSignInAge : policy.RevealMaxSignInAge;
        var needsRecent = purpose != Purpose.Change || isProtected;
        return needsRecent && !admin.Ticket.IsRecentSignIn(maxAge, Now)
            ? Refuse(request, admin, action, state.Label, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
                admin.Ticket.SignedInAt is { } signedIn
                    ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                    : "the session's sign-in time is unknown (Entra didn't send auth_time), so it doesn't count as recent")
            : null;
    }

    /// <summary>Whether SHIP would let the admin show a secret of this computer (Active Directory still decides after that).</summary>
    public AdminRevealState RevealState(bool allowed, bool isCritical, bool isProtected) =>
        !allowed ? AdminRevealState.TurnedOff
        : isCritical ? AdminRevealState.Critical
        : isProtected && !Policy.AllowProtectedAccounts ? AdminRevealState.Protected
        : AdminRevealState.Allowed;

    /// <summary>Until when the session counts as a recent sign-in for showing secrets.</summary>
    public DateTimeOffset? RevealSignInUntil(AdminSession admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return admin.Ticket.RecentSignInUntil(Policy.RevealMaxSignInAge);
    }

    /// <summary>The LAPS expiry times of a computer, read as the admin (never the password).</summary>
    public async Task<AdminLapsStatus> LapsStatusAsync(AdminSession admin, AdminObjectState computer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(computer);
        var entry = await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(computer.Id),
            objects.Rules.Without([AdminSecretText.WindowsLapsExpiry, AdminSecretText.LegacyLapsExpiry]), 1, cancellationToken);
        var details = computer.Details;
        return new AdminLapsStatus(
            computer.Id,
            entry?.Has(AdminSecretText.WindowsLapsExpiry) == true,
            AdminObjectText.FileTime(entry?.Number(AdminSecretText.WindowsLapsExpiry)),
            entry?.Has(AdminSecretText.LegacyLapsExpiry) == true,
            AdminObjectText.FileTime(entry?.Number(AdminSecretText.LegacyLapsExpiry)),
            RevealState(Policy.AllowLapsReveal, details.IsCritical, details.Summary.IsProtected),
            !details.IsCritical && (!details.Summary.IsProtected || Policy.AllowProtectedAccounts),
            RevealSignInUntil(admin));
    }

    /// <summary>
    /// A recovery key of <paramref name="computerDistinguishedName"/> from its msFVE-RecoveryInformation entry; null when the
    /// entry isn't one or isn't directly under that computer.
    /// </summary>
    public static AdminBitLockerKey? ToKey(AdminEntry entry, string computerDistinguishedName, Guid computer, string computerName, AdminRevealState reveal)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!entry.Texts("objectClass").Contains(AdminSecretText.RecoveryClass, StringComparer.OrdinalIgnoreCase) || AdminObjects.Id(entry) is not { } id ||
            !string.Equals(AdminDirectoryText.ParentDn(entry.DistinguishedName), computerDistinguishedName, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var (added, nameKeyId) = AdminSecretText.ParseRecoveryName(entry.Text("name") ?? AdminObjectText.ParseLink(entry.DistinguishedName).Name);
        var keyId = entry.Bytes(AdminSecretText.RecoveryGuid) is { Length: 16 } bytes ? new Guid(bytes) : nameKeyId;
        return new AdminBitLockerKey(id, keyId, added ?? AdminObjectText.GeneralizedTime(entry.Text("whenCreated")), computer, computerName, reveal);
    }

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string target, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>The response for a change Active Directory didn't make, logged as a refusal.</summary>
    public BrokerResponse Failed(BrokerRequest request, AdminSession admin, string action, AdminObjectState state, AdminChangeOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(state);
        return outcome switch
        {
            AdminChangeOutcome.NotFound => Refuse(request, admin, action, state.Label, AdminErrorCodes.NotFound, "That computer doesn't exist anymore, or you can't see it.", "the computer disappeared"),
            AdminChangeOutcome.AccessDenied => Refuse(request, admin, action, state.Label, AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to do that.", "Active Directory denied access"),
            AdminChangeOutcome.Conflict => Refuse(request, admin, action, state.Label, AdminErrorCodes.ChangedMeanwhile, "It changed since you opened it. Reload and try again.", "it changed meanwhile"),
            _ => Refuse(request, admin, action, state.Label, BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory refused or reported an error"),
        };
    }

    /// <summary>Runs a directory change, logging a refusal (and passing the exception on) when the call itself fails.</summary>
    public async Task<AdminChangeOutcome> ApplyAsync(AdminSession admin, string action, AdminObjectState state, Func<Task<AdminChangeOutcome>> change)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(change);
        try
        {
            return await change();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRefused(logger, admin.Account.SamAccountName, action, state.Label, "the directory call failed: " + ex.GetType().Name);
            throw;
        }
    }

    /// <summary>The value of a FILETIME attribute as LDAP writes it.</summary>
    public static byte[] FileTimeValue(DateTimeOffset time) => Encoding.UTF8.GetBytes(time.ToFileTime().ToString(CultureInfo.InvariantCulture));

    /// <summary>Clears every value read, once the secrets in it aren't needed anymore.</summary>
    public static void Clear(AdminEntry? entry)
    {
        foreach (var values in entry?.Attributes.Values ?? [])
        {
            foreach (var value in values.Values)
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
    }

    public void LapsShown(AdminSession admin, AdminObjectState computer, AdminLapsSource source)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(computer);
        LogLapsShown(logger, admin.Account.SamAccountName, computer.Label, source switch
        {
            AdminLapsSource.WindowsLapsEncrypted => "Windows LAPS, encrypted",
            AdminLapsSource.WindowsLaps => "Windows LAPS",
            _ => "legacy LAPS",
        });
    }

    public void BitLockerShown(AdminSession admin, AdminObjectState computer, AdminBitLockerKey key)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(computer);
        ArgumentNullException.ThrowIfNull(key);
        LogBitLockerShown(logger, admin.Account.SamAccountName, computer.Label, key.KeyId, key.Id);
    }

    public void LapsExpired(AdminSession admin, AdminObjectState computer, string which)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(computer);
        LogLapsExpired(logger, admin.Account.SamAccountName, computer.Label, which);
    }

    public void Damaged(AdminSession admin, AdminObjectState computer, string what)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(computer);
        LogDamaged(logger, admin.Account.SamAccountName, what, computer.Label);
    }

    public void Searched(AdminSession admin, string keyIdQuery, int found)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogSearched(logger, admin.Account.SamAccountName, keyIdQuery, found);
    }

    [LoggerMessage(EventId = 7300, Level = LogLevel.Information, Message = "Admin {Admin} was shown the LAPS password of {Computer} ({Source}).")]
    private static partial void LogLapsShown(ILogger logger, string admin, string computer, string source);

    [LoggerMessage(EventId = 7301, Level = LogLevel.Information, Message = "Admin {Admin} was shown the BitLocker recovery password of {Computer}, key ID {KeyId} (recovery object {Key}).")]
    private static partial void LogBitLockerShown(ILogger logger, string admin, string computer, Guid? keyId, Guid key);

    [LoggerMessage(EventId = 7302, Level = LogLevel.Information, Message = "Admin {Admin} expired the LAPS password of {Computer} ({Which}); the computer sets a new one the next time it checks.")]
    private static partial void LogLapsExpired(ILogger logger, string admin, string computer, string which);

    [LoggerMessage(EventId = 7303, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} on {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7305, Level = LogLevel.Error, Message = "Admin {Admin} asked for the {What} of {Computer}, but the stored value isn't in the format Windows writes, so it wasn't shown.")]
    private static partial void LogDamaged(ILogger logger, string admin, string what, string computer);

    [LoggerMessage(EventId = 7306, Level = LogLevel.Information, Message = "Admin {Admin} searched BitLocker recovery keys by key ID {KeyId} and found {Found}.")]
    private static partial void LogSearched(ILogger logger, string admin, string keyId, int found);
}
