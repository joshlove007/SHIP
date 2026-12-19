using Microsoft.Extensions.Logging;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Username"/>, "Forgot your username?": emails the username to a recovery email when exactly
/// one account uses it as its recovery email and may reset its password with an emailed code (the recovery rules decide,
/// so protected and out-of-scope accounts never get one). The answer, its timing and its side effects for the caller are
/// the same whatever the address: unknown, shared, ineligible, throttled and failed lookups all look alike, and the mail
/// goes out in the background.
/// </summary>
public sealed partial class RecoveryUsernameOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryThrottle throttle,
    IBrokerMailer mailer,
    TimeProvider timeProvider,
    ILogger<RecoveryUsernameOperation> logger) : IBrokerOperation, IDisposable
{
    public const string SentMessage =
        "If that address belongs to an account, we've sent the username to it. It can take a minute to arrive; check your spam folder too.";

    public const string UnavailableMessage = "Username reminders aren't available right now. Contact your administrator for your username.";

    /// <summary>The most accounts read for one address; any more counts as shared, so nobody gets a reminder.</summary>
    public const int MaxMatches = 10;

    /// <summary>Reminders one address may get per hour, whoever asks.</summary>
    public const int PerAddressPerHour = 3;

    /// <summary>How many lookups may run at once; others wait (within the answer's time floor) or send nothing.</summary>
    public const int MaxConcurrentLookups = 4;

    // Separate from the confirmation codes' budgets, so reminders and codes can't use up each other's.
    private readonly ContactCodeThrottle _addresses = new(timeProvider);
    private readonly SemaphoreSlim _lookups = new(MaxConcurrentLookups, MaxConcurrentLookups);

    public string Name => RecoveryOperations.Username;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryUsernameRequest>(request, out var input) || Normalize(input.Email) is not { } address)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        if (!profiles.Policy.UsernameReminders || !mailer.IsConfigured)
        {
            // About the broker's settings, never the address: the same for everyone who asks.
            LogUnavailable(logger, profiles.Policy.UsernameReminders ? "mail isn't configured on the broker" : "they're turned off in the broker policy");
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.Unavailable, UnavailableMessage);
        }

        var started = recovery.Now();
        var floor = recovery.TimeLeft(started, TimeSpan.Zero);
        string? reason;
        RecoveryAccount? chosen = null;
        if (!await _lookups.WaitAsync(floor > TimeSpan.Zero ? floor : TimeSpan.Zero, cancellationToken))
        {
            reason = "too many reminders are being looked up at once";
        }
        else
        {
            try
            {
                (chosen, reason) = await ChooseAsync(address, cancellationToken);
            }
            finally
            {
                _lookups.Release();
            }
        }

        // The address budget comes first: past it, a reminder takes nothing from the account's recovery attempts, so someone
        // who only knows the address can't use reminders to throttle the owner's own password reset.
        if (chosen is not null && !_addresses.TryReserve((ContactCodeThrottle.AddressKey(address), PerAddressPerHour)))
        {
            reason = $"{chosen.Account.SamAccountName}'s recovery email already got {PerAddressPerHour} reminders in the last hour";
            chosen = null;
        }

        if (chosen is not null && !throttle.TryReserveAttempt(chosen.Account.Sid))
        {
            reason = $"{chosen.Account.SamAccountName} is throttled after repeated attempts";
            chosen = null;
        }

        if (chosen is null)
        {
            LogNotSent(logger, reason!);
        }
        else
        {
            AuditScope.AddTarget(chosen.Account.ObjectGuid, chosen.Account.Sid);
            _ = SendInBackground(RecoveryMail.UsernameReminder(recovery.Mail, chosen), chosen.Account.SamAccountName);
        }

        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new RecoveryUsernameResult(SentMessage));
    }

    public void Dispose() => _lookups.Dispose();

    /// <summary>The address as given, trimmed, when it's one SHIP would save as a recovery email; otherwise null.</summary>
    public static string? Normalize(string? email)
    {
        var trimmed = email?.Trim();
        return trimmed is { Length: > 0 and <= RecoveryUsernameRequest.MaxEmailLength } && !trimmed.Any(char.IsControl) && ProfileFields.IsEmailAddress(trimmed)
            ? trimmed
            : null;
    }

    /// <summary>The one account to remind, or why there's none (for the event log only).</summary>
    private async Task<(RecoveryAccount? Chosen, string Reason)> ChooseAsync(string address, CancellationToken cancellationToken)
    {
        RecoveryEmailMatches found;
        try
        {
            found = await directory.FindRecoveryAccountsByEmailAsync(address, MaxMatches, cancellationToken);
        }
#pragma warning disable CA1031 // Any directory failure gets the same answer as an unknown address.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogLookupFailed(logger, ex);
            return (null, "the directory lookup failed");
        }

        // A list cut short can't say there's only one: the next entry could be another account that may use recovery.
        var accounts = found.Accounts.Where(account => account is not null).DistinctBy(account => account.Account.Sid, StringComparer.OrdinalIgnoreCase).ToList();
        if (found.Truncated || accounts.Count > MaxMatches)
        {
            return (null, $"more than {MaxMatches} accounts have that recovery email");
        }

        var eligible = new List<RecoveryAccount>();
        var refused = new List<string>();
        foreach (var candidate in accounts)
        {
            // Recovery's own rules (enabled, allowed OUs, protected accounts, profiles), and the address must be the one
            // recovery would send codes to, not just one of the attribute's other values.
            if (!string.Equals(candidate.RecoveryEmail?.Trim(), address, StringComparison.OrdinalIgnoreCase))
            {
                refused.Add($"{candidate.Account.SamAccountName} (it's not the recovery email codes go to)");
                continue;
            }

            var match = await profiles.MatchAsync(candidate, cancellationToken);
            if (match.Undecided || MightGetReminderWithItsGroups(candidate, profiles.Policy))
            {
                // Maybe a second account that may use recovery: "exactly one" can't be known, so nobody gets a reminder.
                return (null, $"{candidate.Account.SamAccountName} has that recovery email too and whether it may use recovery couldn't be decided ({match.Refusal ?? "its groups couldn't be read"})");
            }

            var why = match.Refusal
                ?? (!flow.CanUseEmail(candidate, match.Profile!) ? $"its recovery profile '{match.Profile!.Name}' doesn't use email codes" : null);
            if (why is null)
            {
                eligible.Add(candidate);
            }
            else
            {
                refused.Add($"{candidate.Account.SamAccountName} ({why})");
            }
        }

        return eligible.Count switch
        {
            1 => (eligible[0], string.Empty),
            0 when refused.Count == 0 => (null, "no account has that recovery email"),
            0 => (null, $"no account with that recovery email may use it: {string.Join(", ", refused)}"),
            _ => (null, $"more than one account has that recovery email ({string.Join(", ", eligible.Select(account => account.Account.SamAccountName))})"),
        };
    }

    /// <summary>
    /// Whether an account whose groups couldn't be read might, with them, be one that may get a reminder. Unreadable groups
    /// make it count as protected and leave group-based profiles unmatched, so the profile it got says nothing either way.
    /// It might when it can use SHIP, is inside the allowed OUs, and some profile it could fall under covers its OU and
    /// sends email codes: any profile while adminCount doesn't mark it protected (or the default one), otherwise only
    /// profiles that name accounts and allow protected ones. Erring towards "might" only ever means no reminder.
    /// </summary>
    private bool MightGetReminderWithItsGroups(RecoveryAccount candidate, RecoveryPolicy policy)
    {
        var dn = candidate.Account.DistinguishedName;
        if (candidate.GroupSids is not null || !AccountPolicy.CanSignIn(candidate.Account) || !RecoveryEligibility.IsInAllowedOus(dn, policy.AllowedOus))
        {
            return false;
        }

        var maybeUnprotected = candidate.AdminCount == 0;
        return policy.Profiles.Any(profile =>
                   profile is not null &&
                   (maybeUnprotected || profile is { AllowProtectedAccounts: true, IsExplicit: true }) &&
                   RecoveryEligibility.IsInAllowedOus(dn, profile.Ous) &&
                   flow.CanUseEmail(candidate, profile)) ||
               (maybeUnprotected && flow.CanUseEmail(candidate, policy.DefaultProfile));
    }

    private Task SendInBackground(BrokerMail mail, string account) =>
        Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                LogSent(logger, account);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogSendFailed(logger, ex, account);
            }
        });

    [LoggerMessage(EventId = 6300, Level = LogLevel.Information, Message = "Username reminder sent to the recovery email of {Account}.")]
    private static partial void LogSent(ILogger logger, string account);

    [LoggerMessage(EventId = 6301, Level = LogLevel.Warning, Message = "No username reminder sent: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string reason);

    [LoggerMessage(EventId = 6302, Level = LogLevel.Error, Message = "Sending the username reminder to the recovery email of {Account} failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 6303, Level = LogLevel.Error, Message = "Looking up accounts by recovery email for a username reminder failed, so it was answered like any other.")]
    private static partial void LogLookupFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6304, Level = LogLevel.Warning, Message = "Username reminder refused: {Reason}.")]
    private static partial void LogUnavailable(ILogger logger, string reason);
}
