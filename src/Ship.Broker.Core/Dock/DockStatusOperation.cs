using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Dock;

/// <summary>
/// <see cref="DockOperations.Status"/>: account status for a paired host's page (Dock status reads, §8.4). The person's own
/// account for anyone signed in; others only for someone who may manage them (an admin, or the helpdesk within its scope and
/// rules), and only when the host may show the admin console. Accounts are read as that person (S4U), in one search; whether
/// they're protected, ready for recovery or have an authenticator is read with the broker's rights, as the admin and helpdesk
/// pages do. Anything else is simply left out, so "doesn't exist" and "not yours to see" look the same.
/// </summary>
public sealed partial class DockStatusOperation(
    SessionResolver sessions,
    AdminGate adminGate,
    HelpdeskGate helpdeskGate,
    HelpdeskTargets helpdeskTargets,
    IAdminDirectory directory,
    IRecoveryDirectory recovery,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    Authenticators authenticators,
    IPasswordPolicyDirectory passwordPolicies,
    TimeProvider timeProvider,
    ILogger<DockStatusOperation> logger) : IBrokerOperation
{
    // The per-account reads with the broker's rights, at most this many at once.
    private const int Parallelism = 4;

    public string Name => DockOperations.Status;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<DockStatusRequest>(request, out var input) || input.Ids is null ||
            input.Self == input.Ids.Count > 0 || input.Ids.Count > DockStatusRequest.MaxIds || input.Ids.Contains(Guid.Empty))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } resolved)
        {
            return SessionResolver.InvalidSession(request);
        }

        var reader = resolved.Account;
        IReadOnlyList<AdminUserDetails> users;
        if (input.Self)
        {
            users = AdminTarget.Parse(reader.Sid) is { } self && await directory.GetUserAsync(reader, self, cancellationToken) is { } own &&
                    string.Equals(own.Summary.Sid, reader.Sid, StringComparison.OrdinalIgnoreCase)
                ? [own]
                : [];
        }
        else
        {
            users = input.Manage ? await ManagedAsync(input, reader, request.Operation, cancellationToken) : [];
        }

        var statuses = new DockAccountStatus[users.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, users.Count), new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = cancellationToken },
            async (index, token) => statuses[index] = await StatusAsync(users[index], token));
        // A policy fact, the same for every account: unknown when the Authenticator settings can't be used.
        return BrokerResponse.Ok(request.Id, new DockStatusResult(statuses) { MfaAvailable = authenticators.PolicyOrNull?.OffersSecondFactor });
    }

    // The accounts among the ids that the person may manage: all they can read for an admin; for the helpdesk, those it may act on.
    private async Task<IReadOnlyList<AdminUserDetails>> ManagedAsync(DockStatusRequest input, DirectoryAccount reader, string operation, CancellationToken cancellationToken)
    {
        if ((await adminGate.CheckAsync(input.Session, operation, cancellationToken)).Access == AdminAccess.Admin)
        {
            return await directory.GetUsersAsync(reader, input.Ids, cancellationToken);
        }

        if ((await helpdeskGate.CheckAsync(input.Session, operation, cancellationToken)).Access != HelpdeskAccess.Helpdesk)
        {
            return [];
        }

        var policy = helpdeskGate.Policy;
        var managed = new List<AdminUserDetails>();
        foreach (var user in await directory.GetUsersAsync(reader, input.Ids, cancellationToken))
        {
            if (await helpdeskTargets.MayManageAsync(reader, policy, user, cancellationToken))
            {
                managed.Add(user);
            }
        }

        return managed;
    }

    private async Task<DockAccountStatus> StatusAsync(AdminUserDetails user, CancellationToken cancellationToken)
    {
        var summary = user.Summary;
        RecoveryAccount? account = null;
        bool? recoveryReady = null;
        bool? mfaEnrolled = null;
        try
        {
            account = await recovery.FindRecoveryAccountBySidAsync(summary.Sid, cancellationToken);
            if (account is not null && string.Equals(account.Account.Sid, summary.Sid, StringComparison.OrdinalIgnoreCase))
            {
                recoveryReady = await RecoveryReadyAsync(account, cancellationToken);
                // Authenticator settings that can't be used leave it unknown; only apps turned off mean none.
                mfaEnrolled = await MfaEnrolledAsync(account, cancellationToken);
            }
            else
            {
                account = null;
            }
        }
#pragma warning disable CA1031 // What couldn't be read is left out (unknown); protection then fails closed.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, summary.SamAccountName, "recovery and authenticator status");
        }

        var lockedUntil = await LockedUntilAsync(user, cancellationToken);
        return new DockAccountStatus(
            summary.Id,
            summary.LockedOut,
            lockedUntil,
            !summary.Enabled,
            user.PasswordNeverExpires ? null : user.PasswordExpires,
            user.PasswordNeverExpires,
            user.PasswordMustChange,
            recoveryReady,
            mfaEnrolled,
            user.LastLogon,
            // SHIP's protected test, as the helpdesk applies it: adminCount, a protected group, or membership that can't be read.
            summary.IsProtected || account is null || RecoveryEligibility.IsProtected(account));
    }

    // When the lockout ends: when it began plus the lockout duration that applies, the fine-grained policy's (msDS-ResultantPSO,
    // read with the broker's rights, as a person can't read policies) or else the domain's. Left out (null) when the account
    // isn't locked, when a policy applies but can't be read (never the domain's duration instead), when the duration can't be
    // read, when the lockout lasts until an admin unlocks it, and when the end has passed already (the directory still says locked).
    private async Task<DateTimeOffset?> LockedUntilAsync(AdminUserDetails user, CancellationToken cancellationToken)
    {
        if (!user.Summary.LockedOut || user.LockedOutSince is not { } since)
        {
            return null;
        }

        // Only its SID is used, to find the account's policy.
        var summary = user.Summary;
        var account = new DirectoryAccount(summary.Sid, summary.SamAccountName, summary.UserPrincipalName, summary.DisplayName, user.DistinguishedName, summary.Enabled, summary.Id);
        try
        {
            var read = await passwordPolicies.ReadResultantPolicyAsync(account, [PasswordSettingsText.LockoutDuration, "objectClass"], cancellationToken);
            (bool Read, TimeSpan? Duration) found;
            if (read.Applies)
            {
                found = read.Policy is { } policy && PasswordSettingsText.IsPasswordSettings(policy)
                    ? PasswordSettingsText.LockoutDurationOf(policy, PasswordSettingsText.LockoutDuration)
                    : (false, null);
            }
            else
            {
                found = await passwordPolicies.ReadDomainPolicyAsync(["lockoutDuration"], cancellationToken) is { } domain
                    ? PasswordSettingsText.LockoutDurationOf(domain, "lockoutDuration")
                    : (false, null);
            }

            if (!found.Read)
            {
                LogUnreadable(logger, null, account.SamAccountName, "the lockout duration");
                return null;
            }

            return found.Duration is { } duration && since + duration is var until && until > timeProvider.GetUtcNow() ? until : null;
        }
#pragma warning disable CA1031 // What couldn't be read is left out (unknown).
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, account.SamAccountName, "the lockout duration");
            return null;
        }
    }

    // Whether the account has everything its recovery profile needs, as "Check a user" in Settings decides it.
    // Unknown (null) when the Authenticator settings can't be used or what's stored can't be read; false only when apps are off.
    private async Task<bool?> MfaEnrolledAsync(RecoveryAccount account, CancellationToken cancellationToken)
    {
        if (authenticators.PolicyOrNull is not { } policy)
        {
            return null;
        }

        if (!policy.Enabled)
        {
            return false;
        }

        var read = await authenticators.ReadWithoutSecretAsync(account.Account, cancellationToken);
        if (read.Unreadable)
        {
            LogUnreadable(logger, null, account.Account.SamAccountName, "its stored authenticator app");
            return null;
        }

        return read.Record is not null;
    }

    // Unknown (null) when which profile applies can't be decided, for example a profile's group can't be looked up.
    private async Task<bool?> RecoveryReadyAsync(RecoveryAccount account, CancellationToken cancellationToken)
    {
        var current = profiles.Policy;
        if (!current.Enabled)
        {
            return false;
        }

        var match = await profiles.MatchAsync(account, current, cancellationToken);
        if (match.Profile is not { } profile)
        {
            if (match.Undecided)
            {
                LogUnreadable(logger, null, account.Account.SamAccountName, "which recovery profile applies");
                return null;
            }

            return false;
        }

        var email = flow.CanUseEmail(account, profile);
        var questions = await flow.QuestionsAsync(account, profile, cancellationToken) is not null;
        var authenticator = await flow.HasAuthenticatorAsync(account, profile, cancellationToken);
        var push = await flow.PushDestinationAsync(account, profile, cancellationToken) is not null;
        return profile.Next(email, questions, email, questions, authenticator, authenticator, push, push) == RecoveryStep.Done;
    }

    [LoggerMessage(EventId = 8040, Level = LogLevel.Warning, Message = "A Dock status read couldn't read {What} for {Account}; it's left out of the answer.")]
    private static partial void LogUnreadable(ILogger logger, Exception? exception, string account, string what);
}
