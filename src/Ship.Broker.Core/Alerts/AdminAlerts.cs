using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PushChannels;

namespace Ship.Broker.Core.Alerts;

/// <summary>
/// Watches for what the admins are told about (<see cref="AdminAlertsPolicy"/>), checked by <see cref="NotificationWorker"/>
/// with its schedule. Privileged group members are compared with those seen last, so a change made anywhere (ADUC too) is
/// noticed (one made and undone between two looks isn't); the first look at a group only records it. Turning alerts down
/// is itself an alert, sent the way they went before. Each check fails on its own.
/// </summary>
public sealed partial class AdminAlerts(
    IOptionsMonitor<AdminAlertsPolicy> policy, IOptionsMonitor<AdminPolicy> admin, INotificationDirectory directory, IBrokerMailer mailer,
    PushSender pushSender, PushDestinations pushDestinations, PushHttp http, AlertStateStore state, RecoveryRefusals refusals,
    IEnumerable<AlertWebhookSecret> secrets, TimeProvider timeProvider, ILogger<AdminAlerts> logger)
{
    public static readonly TimeSpan StormWindow = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan AbuseWindow = TimeSpan.FromHours(1);

    /// <summary>After a storm or abuse alert, how long before the next.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromHours(1);

    private const int MaxMembers = 5000;

    // The domain's groups by RID and the built-in ones by SID, so renaming one hides nothing. DnsAdmins has no fixed RID.
    private static readonly (string Rid, string Name)[] DomainGroups =
        [("512", "Domain Admins"), ("518", "Schema Admins"), ("519", "Enterprise Admins"), ("520", "Group Policy Creator Owners"), ("526", "Key Admins"), ("527", "Enterprise Key Admins")];

    private static readonly (string Sid, string Name)[] BuiltInGroups =
    [
        ("S-1-5-32-544", "Administrators"), ("S-1-5-32-548", "Account Operators"), ("S-1-5-32-549", "Server Operators"),
        ("S-1-5-32-550", "Print Operators"), ("S-1-5-32-551", "Backup Operators"),
    ];

    private readonly HashSet<string> _tooLarge = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _lastStorm = DateTimeOffset.MinValue;
    private DateTimeOffset _lastAbuse = DateTimeOffset.MinValue;

    private sealed record WatchedGroup(string Name, Dictionary<string, string> Members);

    private sealed record SentTo(
        bool GroupChanges, bool BrokerOffline, bool LockoutStorms, bool RecoveryAbuse, bool Email, bool Push, string? Webhook, bool Secret, bool AllowPrivateNetwork);

    private sealed class Seen
    {
        public Dictionary<string, WatchedGroup> Groups { get; init; } = new(StringComparer.OrdinalIgnoreCase);

        public SentTo? Settings { get; set; }
    }

    /// <summary>The webhook secret, when the host can keep one and it's set.</summary>
    public string? WebhookSecret => secrets.FirstOrDefault()?.Read();

    public async Task CheckAsync(CancellationToken cancellationToken)
    {
        if (policy.CurrentOrNull() is not { } current)
        {
            return;
        }

        var now = timeProvider.GetUtcNow();
        await TryCheckAsync("turned down", () => CheckSettingsAsync(current, cancellationToken), cancellationToken);
        if (current.GroupChanges)
        {
            await TryCheckAsync("privileged groups", () => CheckGroupsAsync(current, cancellationToken), cancellationToken);
        }

        if (current.LockoutStorms && now - _lastStorm >= Quiet)
        {
            await TryCheckAsync("lockout storms", async () =>
            {
                var locked = await directory.FindLockedOutAsync(now - StormWindow, MaxMembers, cancellationToken);
                if (locked.Count >= current.LockoutStormAccounts)
                {
                    _lastStorm = now;
                    await SendAsync(current, "lockoutStorm", "Lockout storm",
                        $"{locked.Count} accounts were locked out in the last {(int)StormWindow.TotalMinutes} minutes, including " +
                        string.Join(", ", locked.Take(10).Select(account => account.SamAccountName)) + ".", cancellationToken);
                }
            }, cancellationToken);
        }

        if (current.RecoveryAbuse && now - _lastAbuse >= Quiet && refusals.Since(now - AbuseWindow) is var count && count >= current.RecoveryAbuseAttempts)
        {
            _lastAbuse = now;
            await TryCheckAsync("recovery abuse", () => SendAsync(current, "recoveryAbuse", "Many refused password recoveries",
                $"{count} password recovery attempts were refused in the last hour. The event log says for which accounts and from where.", cancellationToken), cancellationToken);
        }
    }

    private async Task TryCheckAsync(string check, Func<Task> run, CancellationToken cancellationToken)
    {
        try
        {
            await run();
        }
#pragma warning disable CA1031 // One check that fails doesn't stop the others.
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            LogCheckFailed(logger, ex, check);
        }
    }

    // A state that can't be read stops the checks that use it rather than silently starting over.
    private Seen Load()
    {
        var saved = state.Store.Read() is { Length: > 0 } text ? JsonSerializer.Deserialize<Seen>(text) : null;
        return new Seen
        {
            Groups = new(saved?.Groups ?? [], StringComparer.OrdinalIgnoreCase),
            Settings = saved?.Settings,
        };
    }

    private void Save(Seen seen) => state.Store.Write(JsonSerializer.Serialize(seen));

    private async Task CheckSettingsAsync(AdminAlertsPolicy current, CancellationToken cancellationToken)
    {
        var seen = Load();
        var now = new SentTo(
            current.GroupChanges, current.BrokerOffline, current.LockoutStorms, current.RecoveryAbuse, current.Email, current.Push,
            string.IsNullOrWhiteSpace(current.WebhookUrl) ? null : current.WebhookUrl.Trim(), WebhookSecret is not null, current.AllowPrivateNetwork);
        if (seen.Settings == now)
        {
            return;
        }

        if (seen.Settings is { } before)
        {
            List<string> off =
            [
                .. new (bool Was, bool Is, string Name)[]
                {
                    (before.GroupChanges, now.GroupChanges, "privileged group changes"),
                    (before.BrokerOffline, now.BrokerOffline, "broker offline"),
                    (before.LockoutStorms, now.LockoutStorms, "lockout storms"),
                    (before.RecoveryAbuse, now.RecoveryAbuse, "recovery abuse"),
                    (before.Email, now.Email, "email"),
                    (before.Push, now.Push, "push"),
                    (before.Secret, now.Secret, "the webhook secret"),
                }.Where(setting => setting.Was && !setting.Is).Select(setting => setting.Name),
            ];
            if (before.Webhook is not null && before.Webhook != now.Webhook)
            {
                off.Add("the webhook address");
            }

            if (off.Count > 0)
            {
                var old = new AdminAlertsPolicy
                {
                    Email = before.Email, Push = before.Push, WebhookUrl = before.Webhook, AllowPrivateNetwork = before.AllowPrivateNetwork,
                };
                await SendAsync(old, "alertsChanged", "Admin alerts turned down", "Turned off or changed: " + string.Join(", ", off) + ".", cancellationToken);
            }
        }

        seen.Settings = now;
        Save(seen);
    }

    private async Task<List<(string Sid, string Name)>> WatchedGroupsAsync(CancellationToken cancellationToken)
    {
        var watched = new List<(string Sid, string Name)>(BuiltInGroups);
        if (await directory.FindDomainSidAsync(cancellationToken) is { } domain)
        {
            watched.AddRange(DomainGroups.Select(group => ($"{domain}-{group.Rid}", group.Name)));
        }

        var own = admin.CurrentOrNull()?.Group?.Trim();
        foreach (var name in new[] { "DnsAdmins", own })
        {
            if (name is { Length: > 0 } && await directory.FindGroupSidAsync(name, cancellationToken) is { } sid &&
                !watched.Any(group => string.Equals(group.Sid, sid, StringComparison.OrdinalIgnoreCase)))
            {
                watched.Add((sid, name));
            }
        }

        return watched;
    }

    private async Task CheckGroupsAsync(AdminAlertsPolicy current, CancellationToken cancellationToken)
    {
        var seen = Load();
        var watched = await WatchedGroupsAsync(cancellationToken);
        var adminSid = await AdminGroupSidAsync(cancellationToken);
        // Whoever was an admin before this change hears of it too, even if the change removed them.
        var adminsBefore = adminSid is not null && seen.Groups.TryGetValue(adminSid, out var previous) ? previous.Members.Keys.ToList() : [];
        var changed = false;
        var changes = new List<string>();
        foreach (var (sid, name) in watched)
        {
            await TryCheckAsync("group " + name, async () =>
            {
                if (await directory.FindGroupMembersAsync(sid, MaxMembers + 1, cancellationToken) is not { } members)
                {
                    if (seen.Groups.Remove(sid))
                    {
                        changes.Add($"{name}: this group can no longer be found.");
                        changed = true;
                    }

                    return;
                }

                if (members.Count > MaxMembers)
                {
                    if (_tooLarge.Add(sid))
                    {
                        LogTooLarge(logger, name, MaxMembers);
                    }

                    return;
                }

                var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var member in members)
                {
                    found[member.Sid] = member.SamAccountName;
                }

                if (seen.Groups.TryGetValue(sid, out var before))
                {
                    var old = new Dictionary<string, string>(before.Members, StringComparer.OrdinalIgnoreCase);
                    var added = found.Where(member => !old.ContainsKey(member.Key)).Select(member => member.Value).Order(StringComparer.OrdinalIgnoreCase).ToList();
                    var removed = old.Where(member => !found.ContainsKey(member.Key)).Select(member => member.Value).Order(StringComparer.OrdinalIgnoreCase).ToList();
                    if (added.Count == 0 && removed.Count == 0)
                    {
                        return;
                    }

                    changes.Add($"{name}:" + (added.Count > 0 ? " added " + string.Join(", ", added) + "." : string.Empty) +
                        (removed.Count > 0 ? " Removed " + string.Join(", ", removed) + "." : string.Empty));
                }

                seen.Groups[sid] = new WatchedGroup(name, found);
                changed = true;
            }, cancellationToken);
        }

        // Seen before and not watched now: deleted or renamed (DnsAdmins, SHIP's admin group), or the admin group setting changed.
        foreach (var (sid, gone) in seen.Groups.Where(group => !watched.Any(now => string.Equals(now.Sid, group.Key, StringComparison.OrdinalIgnoreCase))).ToList())
        {
            changes.Add($"{gone.Name}: this group is no longer watched. It was deleted or renamed, or the admin group setting changed.");
            seen.Groups.Remove(sid);
            changed = true;
        }

        if (changes.Count > 0)
        {
            await SendAsync(current, "groupChange", "Privileged group changed", string.Join('\n', changes), cancellationToken, adminsBefore);
        }

        if (changed)
        {
            Save(seen);
        }
    }

    private async Task<string?> AdminGroupSidAsync(CancellationToken cancellationToken) =>
        admin.CurrentOrNull()?.Group?.Trim() is { Length: > 0 } group ? await directory.FindGroupSidAsync(group, cancellationToken) : null;

    private async Task SendAsync(
        AdminAlertsPolicy current, string kind, string title, string message, CancellationToken cancellationToken,
        IReadOnlyList<string>? alsoTell = null)
    {
        LogAlert(logger, title, message);
        if ((current.Email && mailer.IsConfigured) || current.Push)
        {
            await TryCheckAsync("telling the admins", () => TellAdminsAsync(current, title, message, alsoTell ?? [], cancellationToken), cancellationToken);
        }

        if (!string.IsNullOrWhiteSpace(current.WebhookUrl) && WebhookSecret is { } secret &&
            await AlertWebhook.SendAsync(http, current.WebhookUrl, secret, current.AllowPrivateNetwork, kind, title, message, timeProvider.GetUtcNow(), cancellationToken)
                is { } problem)
        {
            LogNotSent(logger, title, "the webhook", problem);
        }
    }

    private async Task TellAdminsAsync(
        AdminAlertsPolicy current, string title, string message, IReadOnlyList<string> alsoTell, CancellationToken cancellationToken)
    {
        var recipients = new HashSet<string>(alsoTell, StringComparer.OrdinalIgnoreCase);
        if (await AdminGroupSidAsync(cancellationToken) is { } group &&
            await directory.FindGroupMembersAsync(group, MaxMembers, cancellationToken) is { } admins)
        {
            recipients.UnionWith(admins.Select(member => member.Sid));
        }

        if (recipients.Count == 0)
        {
            LogNotSent(logger, title, "the admins", "there's no admin group to send it to");
            return;
        }

        foreach (var sid in recipients)
        {
            try
            {
                if (await directory.FindContactAsync(sid, cancellationToken) is not { } contact)
                {
                    continue;
                }

                if (current.Email && mailer.IsConfigured &&
                    (string.IsNullOrWhiteSpace(contact.Mail) ? contact.RecoveryEmail : contact.Mail) is { Length: > 0 } address)
                {
                    await mailer.SendAsync(new BrokerMail(address, "SHIP alert: " + title, message), cancellationToken);
                }

                if (current.Push && pushSender.Policy is { } push && push.Enabled.Any() &&
                    await pushDestinations.UsableAsync(contact.Account, push, cancellationToken) is { } destination &&
                    pushSender.CanSend(push, destination.Kind))
                {
                    await pushSender.SendAsync(destination, new PushMessage("SHIP alert: " + title, message), cancellationToken);
                }
            }
#pragma warning disable CA1031 // One admin who can't be reached doesn't stop the others.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogNotSent(logger, title, sid, ex.Message);
            }
        }
    }

    [LoggerMessage(EventId = 7700, Level = LogLevel.Warning, Message = "Admin alert: {Title}. {Details}")]
    private static partial void LogAlert(ILogger logger, string title, string details);

    [LoggerMessage(EventId = 7701, Level = LogLevel.Warning, Message = "The admin alert '{Title}' didn't reach {Recipient}: {Reason}")]
    private static partial void LogNotSent(ILogger logger, string title, string recipient, string reason);

    [LoggerMessage(EventId = 7702, Level = LogLevel.Error, Message = "The admin alert check '{Check}' failed.")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception, string check);

    [LoggerMessage(EventId = 7703, Level = LogLevel.Warning, Message = "{Group} has more than {Max} members, so changes to it aren't alerted.")]
    private static partial void LogTooLarge(ILogger logger, string group, int max);
}
