using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Queries;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Reports;

/// <summary>
/// The Reports page's own reports, read only and for admins only. The enrollment report finds the users as the admin (S4U),
/// so it only counts users the admin can read; whether each has an authenticator app, security questions or a push channel
/// is read the way a user's page reads it (with the broker's rights, since those attributes are usually confidential), and
/// only ever counted: no value leaves the broker. The usage report counts SHIP's own events in its activity log. A Reports
/// section the broker can't use refuses them (event 2006); nothing else depends on it.
/// </summary>
public sealed partial class ReportActions(
    AdminGate gate,
    AdminObjects objects,
    IQueryDirectory queries,
    Authenticators authenticators,
    SecurityQuestions questions,
    PushDestinations pushes,
    IOptionsMonitor<PushChannelsPolicy> pushPolicy,
    IAuditLogReader log,
    ActivityLog activity,
    IOptionsMonitor<HistoryPolicy> history,
    IOptionsMonitor<ReportsPolicy> policy,
    TimeProvider timeProvider,
    ILogger<ReportActions> logger)
{
    /// <summary>Users whose methods are read at once.</summary>
    public const int Parallelism = 8;

    private const long AccountDisabled = 0x2;

    public async Task<BrokerResponse> EnrollmentAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminEnrollmentRequest>(request, out var input) ||
            (input.Scope is not null && AdminTarget.Parse(input.Scope) is not { ObjectGuid: not null }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, current, refusal) = await EnterAsync(request, input.Session, "the enrollment report", cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return unavailable;
        }

        var scopeName = "The whole domain";
        string? baseDn = null;
        var inGroup = string.Empty;
        if (input.Scope is not null)
        {
            var scope = await objects.ReadAsync(admin.Account, AdminTarget.Parse(input.Scope), cancellationToken);
            if (scope is null || !(AdminObjectText.IsContainer(scope.Details.Summary.Kind) || scope.Details.Summary.Kind == AdminObjectKind.Group))
            {
                return Refuse(request, admin, "the enrollment report", AdminReportErrorCodes.ScopeNotFound,
                    "That OU or group doesn't exist anymore, or you can't see it.", "the scope isn't an OU, container or group the admin can see");
            }

            var summary = scope.Details.Summary;
            if (summary.Kind == AdminObjectKind.Group)
            {
                scopeName = $"Members of {summary.Name}";
                // Members through their primary group (Domain Users, say) aren't in memberOf.
                var rid = scope.Details.Sid is { } sid && sid.LastIndexOf('-') is var dash and > 0 ? sid[(dash + 1)..] : null;
                inGroup = $"(|(memberOf:{QueryText.InChain}:={DirectoryText.LdapFilter.Escape(AdminObjectText.ParseLink(scope.Entry.DistinguishedName).DistinguishedName)})" +
                          (rid is null ? string.Empty : $"(primaryGroupID={rid})") + ")";
            }
            else
            {
                scopeName = summary.Kind == AdminObjectKind.Domain ? scopeName : $"{summary.Location}/{summary.Name}";
                baseDn = AdminObjectText.ParseLink(scope.Entry.DistinguishedName).DistinguishedName;
            }
        }

        var recoveryEmailHidden = objects.Rules.NeverRead.Contains(ProfileAttributes.RecoveryEmail);
        var attributes = objects.Rules.Without([.. AdminObjects.SummaryAttributes, ProfileAttributes.RecoveryEmail]);
        var filter = $"(&{AdminDirectoryText.AllUsersFilter}(!{QueryText.Flag(AccountDisabled)}){inGroup})";
        var found = await queries.SearchAsync(admin.Account, new QuerySearch(filter, attributes, current!.MaxUsers, baseDn), cancellationToken);
        var authenticatorOn = authenticators.PolicyOrNull is { Enabled: true };
        // Recovery asks this many answers, so fewer usable ones don't count as set up.
        var questionsNeeded = questions.PolicyOrNull is { Enabled: true } questionsPolicy ? questionsPolicy.EffectiveQuestionsToAsk : (int?)null;
        var questionsOn = questionsNeeded is not null;
        var push = pushPolicy.CurrentOrNull() is { } pushes && pushes.Enabled.Any() ? pushes : null;
        var notInUse = new List<string>();
        if (recoveryEmailHidden)
        {
            notInUse.Add("Recovery email");
        }

        if (!authenticatorOn)
        {
            notInUse.Add("Authenticator app");
        }

        if (!questionsOn)
        {
            notInUse.Add("Security questions");
        }

        if (push is null)
        {
            notInUse.Add("Push channel");
        }

        var unreadable = 0;
        var users = new List<EnrolledUser>();
        using var gateReads = new SemaphoreSlim(Parallelism, Parallelism);
        var reads = found.Entries
            .Select(entry => (Entry: entry, Summary: AdminObjects.ToSummary(entry), Sid: AdminObjectText.SidText(entry.Bytes("objectSid"))))
            .Where(item => item.Summary is { Kind: AdminObjectKind.User })
            .DistinctBy(item => item.Summary!.Id)
            .Select(async item =>
            {
                await gateReads.WaitAsync(cancellationToken);
                try
                {
                    var (user, complete) = await ReadUserAsync(item.Entry, item.Summary!, item.Sid, recoveryEmailHidden, authenticatorOn, questionsNeeded, push, cancellationToken);
                    lock (users)
                    {
                        users.Add(user);
                        unreadable += complete ? 0 : 1;
                    }
                }
                finally
                {
                    gateReads.Release();
                }
            })
            .ToList();
        await Task.WhenAll(reads);

        var (total, byOu) = EnrollmentTally.Count(users);
        var details = $"{scopeName}: {total.Users} users, {unreadable} not fully readable";
        LogShown(logger, admin.Account.SamAccountName, "the enrollment report", details);
        return BrokerResponse.Ok(request.Id, new AdminEnrollmentReport(scopeName, total, byOu, found.More, notInUse, unreadable, current.MaxUsers));
    }

    public async Task<BrokerResponse> UsageAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUsageRequest>(request, out var input) || input.Days is < 1 or > AdminUsageRequest.MaxDays)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, current, refusal) = await EnterAsync(request, input.Session, "the usage report", cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // The same log as the Activity page, so the same switch: an admin who turned that off doesn't want it read here either.
        if (history.CurrentOrNull() is not { Activity: true } || !log.IsAvailable)
        {
            return Refuse(request, admin, "the usage report", AdminReportErrorCodes.UsageUnavailable,
                "The usage report counts SHIP's own events in its activity log, which is turned off (Settings, History and activity) or not available here (direct LDAP mode).",
                "the activity log is off or not available");
        }

        var now = timeProvider.GetUtcNow();
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var firstDay = today.AddDays(1 - input.Days);
        var from = new DateTimeOffset(firstDay.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
        var filter = new ActivityLog.Filter(from, now.AddMinutes(1), UsageTally.Ranges, null, null, null, $"usage report, {input.Days} days");
        ActivityLog.Found? found;
        try
        {
            found = await activity.SearchAsync(filter, current!.MaxEventsScanned, cancellationToken);
        }
        catch (AuditLogException ex)
        {
            LogUnreadable(logger, ex, admin.Account.SamAccountName);
            return BrokerResponse.Fail(request.Id, AdminHistoryErrorCodes.LogUnreadable, "SHIP couldn't read its activity log. The broker's event log has the details.");
        }

        if (found is null)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "Other searches of the activity log are running. Try again in a moment.");
        }

        var report = UsageTally.Count(UsageTally.Of(found), firstDay, input.Days, found.Truncated);
        var details = $"{input.Days} days, {found.Matches.Count} events{(found.Truncated ? ", cut short" : string.Empty)}";
        LogShown(logger, admin.Account.SamAccountName, "the usage report", details);
        return BrokerResponse.Ok(request.Id, report);
    }

    /// <summary>
    /// What <paramref name="entry"/> has set up, counted the way recovery and sign-in would use it: an authenticator SHIP can
    /// read, at least <paramref name="questionsNeeded"/> answers it can check, a push destination it may send to. A stored
    /// method that can't be read (damaged, in a format SHIP can't use, or a store that fails) counts as not set up and makes
    /// the user not fully readable.
    /// </summary>
    private async Task<(EnrolledUser User, bool Complete)> ReadUserAsync(
        AdminEntry entry, AdminObjectSummary summary, string? sid, bool recoveryEmailHidden, bool authenticatorOn, int? questionsNeeded, PushChannelsPolicy? push,
        CancellationToken cancellationToken)
    {
        var recoveryEmail = !recoveryEmailHidden && entry.Texts(ProfileAttributes.RecoveryEmail).Any(address => address.Contains('@', StringComparison.Ordinal));
        if (sid is null || summary.SamAccountName is null)
        {
            return (new EnrolledUser(summary.Location, recoveryEmail, false, false, false), false);
        }

        var account = new DirectoryAccount(sid, summary.SamAccountName, entry.Text("userPrincipalName") ?? string.Empty, entry.Text("displayName") ?? summary.Name, AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName, true, summary.Id);
        var complete = true;
        var (authenticator, questionsSet, pushChannel) = (false, false, false);
        try
        {
            if (authenticatorOn)
            {
                var read = await authenticators.ReadWithoutSecretAsync(account, cancellationToken);
                authenticator = read.Record is not null;
                complete &= !read.Unreadable;
            }

            if (questionsNeeded is { } needed)
            {
                var (set, raw) = await questions.ReadAsync(account, cancellationToken);
                questionsSet = set is not null && questions.Usable(set).Count >= needed;
                complete &= set is not null || raw is null;
            }

            if (push is not null)
            {
                var read = await pushes.ReadAsync(account, cancellationToken);
                pushChannel = PushDestinations.Usable(read, push) is not null;
                complete &= !read.Unreadable;
            }
        }
#pragma warning disable CA1031 // One user's methods that can't be read count as not set up; the report says how many.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUserUnreadable(logger, ex, summary.SamAccountName);
            complete = false;
        }

        return (new EnrolledUser(summary.Location, recoveryEmail, authenticator, questionsSet, pushChannel), complete);
    }

    private async Task<(AdminSession? Admin, ReportsPolicy? Policy, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string report, CancellationToken cancellationToken)
    {
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, null, refusal);
        }

        var current = policy.CurrentValue;
        return current.Enabled
            ? (admin, current, null)
            : (null, null, Refuse(request, admin, report, AdminReportErrorCodes.ReportsDisabled, "Reports are turned off in the broker policy.", "reports are turned off"));
    }

    private BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string report, string code, string message, string reason)
    {
        LogRefused(logger, admin.Account.SamAccountName, report, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    [LoggerMessage(EventId = 7657, Level = LogLevel.Information, Message = "Admin {Admin} looked at {Report} ({Details}).")]
    private static partial void LogShown(ILogger logger, string admin, string report, string details);

    [LoggerMessage(EventId = 7659, Level = LogLevel.Warning, Message = "Admin {Admin}: {Report} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string report, string reason);

    [LoggerMessage(EventId = 7504, Level = LogLevel.Error, Message = "The broker couldn't read its own event log for admin {Admin} (the usage report).")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string admin);

    [LoggerMessage(EventId = 7658, Level = LogLevel.Warning, Message = "The enrollment report couldn't read all of {Account}'s methods, so it counts them as not set up.")]
    private static partial void LogUserUnreadable(ILogger logger, Exception exception, string account);
}
