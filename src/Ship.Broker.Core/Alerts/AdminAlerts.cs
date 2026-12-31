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
/// noticed; the first look at a group only records it.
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

    private const int MaxMembers = 500;
    private static readonly string[] PrivilegedGroups = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators"];

    private DateTimeOffset _lastStorm = DateTimeOffset.MinValue;
    private DateTimeOffset _lastAbuse = DateTimeOffset.MinValue;

    /// <summary>The webhook secret, when the host can keep one and it's set.</summary>
    public string? WebhookSecret => secrets.FirstOrDefault()?.Read();

    public async Task CheckAsync(CancellationToken cancellationToken)
    {
        if (policy.CurrentOrNull() is not { } current)
        {
            return;
        }

        var now = timeProvider.GetUtcNow();
        if (current.GroupChanges)
        {
            await CheckGroupsAsync(current, cancellationToken);
        }

        if (current.LockoutStorms && now - _lastStorm >= Quiet)
        {
            var locked = await directory.FindLockedOutAsync(now - StormWindow, MaxMembers, cancellationToken);
            if (locked.Count >= current.LockoutStormAccounts)
            {
                _lastStorm = now;
                await SendAsync(current, "lockoutStorm", "Lockout storm",
                    $"{locked.Count} accounts were locked out in the last {(int)StormWindow.TotalMinutes} minutes, including " +
                    string.Join(", ", locked.Take(10).Select(account => account.SamAccountName)) + ".", cancellationToken);
            }
        }

        if (current.RecoveryAbuse && now - _lastAbuse >= Quiet && refusals.Since(now - AbuseWindow) is var count && count >= current.RecoveryAbuseAttempts)
        {
            _lastAbuse = now;
            await SendAsync(current, "recoveryAbuse", "Many refused password recoveries",
                $"{count} password recovery attempts were refused in the last hour. The event log says for which accounts and from where.", cancellationToken);
        }
    }

    private async Task CheckGroupsAsync(AdminAlertsPolicy current, CancellationToken cancellationToken)
    {
        // A state that can't be read stops the check (logged by the worker) rather than silently starting over.
        var seen = state.Store.Read() is { Length: > 0 } text
            ? JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, string>>>(text) ?? []
            : [];
        var names = admin.CurrentOrNull()?.Group?.Trim() is { Length: > 0 } own ? [.. PrivilegedGroups, own] : PrivilegedGroups;
        var checkedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var changed = false;
        var changes = new List<string>();
        foreach (var name in names)
        {
            if (await directory.FindGroupSidAsync(name, cancellationToken) is not { } sid || !checkedSids.Add(sid) ||
                await directory.FindGroupMembersAsync(sid, MaxMembers, cancellationToken) is not { } members)
            {
                continue;
            }

            var found = members.ToDictionary(member => member.Sid, member => member.SamAccountName, StringComparer.OrdinalIgnoreCase);
            if (seen.TryGetValue(sid, out var before))
            {
                var added = found.Where(member => !before.ContainsKey(member.Key)).Select(member => member.Value).Order(StringComparer.OrdinalIgnoreCase).ToList();
                var removed = before.Where(member => !found.ContainsKey(member.Key)).Select(member => member.Value).Order(StringComparer.OrdinalIgnoreCase).ToList();
                if (added.Count == 0 && removed.Count == 0)
                {
                    continue;
                }

                changes.Add($"{name}:" + (added.Count > 0 ? " added " + string.Join(", ", added) + "." : string.Empty) +
                    (removed.Count > 0 ? " Removed " + string.Join(", ", removed) + "." : string.Empty));
            }

            seen[sid] = found;
            changed = true;
        }

        if (changes.Count > 0)
        {
            await SendAsync(current, "groupChange", "Privileged group changed", string.Join('\n', changes), cancellationToken);
        }

        if (changed)
        {
            state.Store.Write(JsonSerializer.Serialize(seen));
        }
    }

    private async Task SendAsync(AdminAlertsPolicy current, string kind, string title, string message, CancellationToken cancellationToken)
    {
        LogAlert(logger, title, message);
        if ((current.Email && mailer.IsConfigured) || current.Push)
        {
            await TellAdminsAsync(current, title, message, cancellationToken);
        }

        if (!string.IsNullOrWhiteSpace(current.WebhookUrl) && WebhookSecret is { } secret &&
            await AlertWebhook.SendAsync(http, current.WebhookUrl, secret, current.AllowPrivateNetwork, kind, title, message, timeProvider.GetUtcNow(), cancellationToken)
                is { } problem)
        {
            LogNotSent(logger, title, "the webhook", problem);
        }
    }

    private async Task TellAdminsAsync(AdminAlertsPolicy current, string title, string message, CancellationToken cancellationToken)
    {
        if (admin.CurrentOrNull()?.Group?.Trim() is not { Length: > 0 } group ||
            await directory.FindGroupSidAsync(group, cancellationToken) is not { } sid ||
            await directory.FindGroupMembersAsync(sid, MaxMembers, cancellationToken) is not { } admins)
        {
            LogNotSent(logger, title, "the admins", "there's no admin group to send it to");
            return;
        }

        foreach (var member in admins)
        {
            try
            {
                if (await directory.FindContactAsync(member.Sid, cancellationToken) is not { } contact)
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
                LogNotSent(logger, title, member.SamAccountName, ex.Message);
            }
        }
    }

    [LoggerMessage(EventId = 7650, Level = LogLevel.Warning, Message = "Admin alert: {Title}. {Details}")]
    private static partial void LogAlert(ILogger logger, string title, string details);

    [LoggerMessage(EventId = 7651, Level = LogLevel.Warning, Message = "The admin alert '{Title}' didn't reach {Recipient}: {Reason}")]
    private static partial void LogNotSent(ILogger logger, string title, string recipient, string reason);
}
