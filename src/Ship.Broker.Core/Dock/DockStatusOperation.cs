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
    PasswordSettingsObjects passwordSettings,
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

        var lockout = users.Any(user => user.Summary.LockedOut) ? await LockoutDurationAsync(reader, cancellationToken) : null;
        var statuses = new DockAccountStatus[users.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, users.Count), new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = cancellationToken },
            async (index, token) => statuses[index] = await StatusAsync(reader, users[index], lockout, token));
        return BrokerResponse.Ok(request.Id, new DockStatusResult(statuses));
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

    // The domain's lockout duration as the person reads it; null when it can't be read or lockouts last until an admin unlocks.
    private async Task<TimeSpan?> LockoutDurationAsync(DirectoryAccount reader, CancellationToken cancellationToken)
    {
        try
        {
            return (await passwordSettings.ReadDomainAsync(reader, cancellationToken))?.LockoutDuration;
        }
#pragma warning disable CA1031 // Only when a lockout ends is lost; the rest of the answer stands.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, reader.SamAccountName, "the domain's lockout duration");
            return null;
        }
    }

    // The domain's lockout duration for this locked account, unless a fine-grained password policy (msDS-ResultantPSO) applies
    // or can't be ruled out: then when the lockout ends isn't known.
    private async Task<TimeSpan?> LockoutForAsync(DirectoryAccount reader, AdminUserDetails user, TimeSpan? domain, CancellationToken cancellationToken)
    {
        var objects = passwordSettings.Objects;
        if (!user.Summary.LockedOut || domain is not { } duration || duration <= TimeSpan.Zero || !objects.IsAvailable)
        {
            return null;
        }

        try
        {
            var entry = await objects.Directory.ReadAsync(
                reader, AdminTarget.FromGuid(user.Summary.Id), objects.Rules.Without([PasswordSettingsText.Resultant]), 1, cancellationToken);
            return entry is not null && entry.Text(PasswordSettingsText.Resultant) is null ? duration : null;
        }
#pragma warning disable CA1031 // Only when the lockout ends is lost.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, user.Summary.SamAccountName, "its fine-grained password policy");
            return null;
        }
    }

    private async Task<DockAccountStatus> StatusAsync(DirectoryAccount reader, AdminUserDetails user, TimeSpan? domainLockout, CancellationToken cancellationToken)
    {
        var summary = user.Summary;
        var lockout = await LockoutForAsync(reader, user, domainLockout, cancellationToken);
        RecoveryAccount? account = null;
        bool? recoveryReady = null;
        bool? mfaEnrolled = null;
        try
        {
            account = await recovery.FindRecoveryAccountBySidAsync(summary.Sid, cancellationToken);
            if (account is not null && string.Equals(account.Account.Sid, summary.Sid, StringComparison.OrdinalIgnoreCase))
            {
                recoveryReady = await RecoveryReadyAsync(account, cancellationToken);
                mfaEnrolled = authenticators.PolicyOrNull is { Enabled: true } && (await authenticators.ReadWithoutSecretAsync(account.Account, cancellationToken)).IsSet;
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

        return new DockAccountStatus(
            summary.Id,
            summary.LockedOut,
            user.LockedOutSince is { } since && lockout is { } duration ? since + duration : null,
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

    // Whether the account has everything its recovery profile needs, as "Check a user" in Settings decides it.
    private async Task<bool> RecoveryReadyAsync(RecoveryAccount account, CancellationToken cancellationToken)
    {
        if ((await profiles.MatchAsync(account, cancellationToken)).Profile is not { } profile)
        {
            return false;
        }

        var email = flow.CanUseEmail(account, profile);
        var questions = await flow.QuestionsAsync(account, profile, cancellationToken) is not null;
        var authenticator = await flow.HasAuthenticatorAsync(account, profile, cancellationToken);
        var push = await flow.PushDestinationAsync(account, profile, cancellationToken) is not null;
        return profile.Next(email, questions, email, questions, authenticator, authenticator, push, push) == RecoveryStep.Done;
    }

    [LoggerMessage(EventId = 8040, Level = LogLevel.Warning, Message = "A Dock status read couldn't read {What} for {Account}; it's left out of the answer.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string account, string what);
}
