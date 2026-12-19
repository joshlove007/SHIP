using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// The shared path of the sign-in and lockout operations: the admin check (and the refusal in direct LDAP mode, event 7104),
/// the AdminLockout section, the user read as the admin (so only users the admin can see are looked up anywhere else), the
/// domain controllers, and the audit events 7620 to 7624, which name the admin, the user and the DCs, never event contents.
/// </summary>
public sealed partial class AdminLockoutActions(
    AdminGate gate,
    AdminObjects objects,
    IAdminDirectory admins,
    ISignInActivityDirectory directory,
    IOptionsMonitor<AdminLockoutPolicy> policy,
    TimeProvider time,
    ILogger<AdminLockoutActions> logger)
{
    /// <summary>The most DCs asked; a domain with more says so.</summary>
    public const int MaxDomainControllers = 50;

    public ISignInActivityDirectory Directory => directory;

    public AdminReadRules Rules => objects.Rules;

    public TimeProvider Time => time;

    /// <summary>The admin, the user as the admin reads it, and the section as it is now.</summary>
    public sealed record Entered(AdminSession Admin, AdminUserDetails User, AdminLockoutPolicy Policy)
    {
        public string Label => $"{User.Summary.SamAccountName} ({User.Summary.Id:D})";
    }

    /// <summary>
    /// The admin and the user, once the session, the admin group, the directory connection and the AdminLockout section allow
    /// it and the admin can see the user; otherwise the refusal. A section that can't be used throws, so nothing runs on defaults.
    /// With <paramref name="recordTarget">, the request's events name the user in its SHIP activity (a search does; only looking doesn't).
    /// </summary>
    public async Task<(Entered? Entered, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, string action, bool recordTarget, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (AdminTarget.Parse(targetText) is not { } target)
        {
            return (null, BrokerRequests.InvalidRequest(request));
        }

        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        if (objects.Unavailable(request, admin) is { } unavailable)
        {
            return (null, unavailable);
        }

        var current = policy.CurrentValue;
        if (!current.Enabled)
        {
            return (null, Refuse(request, admin, action, target.ToString(), AdminLockoutErrorCodes.Disabled,
                "Sign-ins and lockouts across domain controllers are turned off on this broker.", "AdminLockout:Enabled is off"));
        }

        if (await admins.GetUserAsync(admin.Account, target, cancellationToken) is not { } user)
        {
            LogRefused(logger, admin.Account.SamAccountName, action, target.ToString(), "no such user, or not visible to the admin");
            return (null, AdminActions.NotFound(request));
        }

        if (recordTarget)
        {
            AuditScope.AddTarget(user.Summary.Id, user.Summary.Sid);
        }

        return (new Entered(admin, user, current), null);
    }

    /// <summary>
    /// The domain's DCs, the PDC emulator first and then by name, at most <see cref="MaxDomainControllers"/>; null when they
    /// can't be read (or there are none).
    /// </summary>
    public async Task<(IReadOnlyList<DomainController> Items, bool PdcKnown, bool More)?> DomainControllersAsync(CancellationToken cancellationToken)
    {
        if (await directory.ListDomainControllersAsync(cancellationToken) is not { Items.Count: > 0 } found)
        {
            return null;
        }

        var ordered = found.Items
            .Where(item => !string.IsNullOrWhiteSpace(item.Name))
            .DistinctBy(item => item.Name, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(item => found.PdcKnown && item.IsPdc)
            .ThenBy(item => item.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var pdcs = found.PdcKnown ? ordered.Count(item => item.IsPdc) : 0;
        return ordered.Count == 0 ? null : ([.. ordered.Take(MaxDomainControllers)], pdcs == 1, ordered.Count > MaxDomainControllers);
    }

    /// <summary>An AD timestamp in text (FILETIME), or null for 0, "never" and what isn't one.</summary>
    public static DateTimeOffset? FileTime(IReadOnlyDictionary<string, string>? values, string name) =>
        values is not null && values.TryGetValue(name, out var text) && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value)
            ? AdminObjectText.FileTime(value)
            : null;

    public static int? Number(IReadOnlyDictionary<string, string>? values, string name) =>
        values is not null && values.TryGetValue(name, out var text) && int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) && value >= 0
            ? value
            : null;

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string target, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    public void Searched(Entered entered, int hours, IEnumerable<string> domainControllers, int events, int sources, bool truncated)
    {
        ArgumentNullException.ThrowIfNull(entered);
        ArgumentNullException.ThrowIfNull(domainControllers);
        if (!logger.IsEnabled(LogLevel.Information))
        {
            return;
        }

        var names = string.Join(", ", domainControllers);
        LogSearched(logger, entered.Admin.Account.SamAccountName, entered.Label, hours, names, events, sources,
            truncated ? "; it stopped at the most events or the time limit, so older events may be missing" : string.Empty);
    }

    public void LogUnreadable(Entered entered, DomainController domainController, string reason)
    {
        ArgumentNullException.ThrowIfNull(entered);
        ArgumentNullException.ThrowIfNull(domainController);
        LogLogUnreadable(logger, entered.Admin.Account.SamAccountName, entered.Label, domainController.Name, reason);
    }

    public void ReadSignIns(Entered entered, int asked, int unanswered)
    {
        ArgumentNullException.ThrowIfNull(entered);
        LogSignIns(logger, entered.Admin.Account.SamAccountName, entered.Label, asked, unanswered);
    }

    public void Unanswered(Entered entered, DomainController domainController, string reason)
    {
        ArgumentNullException.ThrowIfNull(entered);
        ArgumentNullException.ThrowIfNull(domainController);
        LogUnanswered(logger, entered.Admin.Account.SamAccountName, entered.Label, domainController.Name, reason);
    }

    [LoggerMessage(EventId = 7620, Level = LogLevel.Information, Message = "Admin {Admin} searched where {Target}'s failed sign-ins and lockouts come from: the last {Hours} hours on {DomainControllers}, {Events} events read, {Sources} sources found{Truncated}.")]
    private static partial void LogSearched(ILogger logger, string admin, string target, int hours, string domainControllers, int events, int sources, string truncated);

    [LoggerMessage(EventId = 7621, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7622, Level = LogLevel.Warning, Message = "Admin {Admin}: the Security log of {DomainController} couldn't be read (or only partly) while searching for {Target}'s lockouts: {Reason}.")]
    private static partial void LogLogUnreadable(ILogger logger, string admin, string target, string domainController, string reason);

    [LoggerMessage(EventId = 7623, Level = LogLevel.Debug, Message = "Admin {Admin} read {Target}'s sign-ins on {Asked} domain controllers ({Unanswered} didn't answer).")]
    private static partial void LogSignIns(ILogger logger, string admin, string target, int asked, int unanswered);

    [LoggerMessage(EventId = 7624, Level = LogLevel.Warning, Message = "Admin {Admin}: {DomainController} didn't give {Target}'s sign-ins: {Reason}.")]
    private static partial void LogUnanswered(ILogger logger, string admin, string target, string domainController, string reason);
}
