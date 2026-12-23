using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>What the granted scopes say about a person, without <c>sub</c>, and their photo when <c>profile</c> was granted.</summary>
public sealed record OidcPersonClaims(JsonObject Claims, string? PhotoDataUrl);

/// <summary>
/// The profile, email and group claims of a person for an app, as the directory says now: the same for the ID token and
/// userinfo. It decides nothing about who may sign in; its callers check that first.
/// </summary>
public sealed partial class OidcClaims(
    IAccountDirectory accounts,
    IAdminDirectory directory,
    IRecoveryDirectory recoveryDirectory,
    IOptionsMonitor<AdminPolicy> admins,
    IOptionsMonitor<HelpdeskPolicy> helpdesk,
    RecoveryProfiles profiles,
    RecoveryFlow recovery,
    Authenticators authenticators,
    ILogger<OidcClaims> logger)
{
    /// <summary>
    /// The claims for <paramref name="scopes"/>, or null when the profile, a role or a group couldn't be read (or a group
    /// couldn't be found): the answer is then <c>temporarily_unavailable</c>, never a claim that's silently incomplete. Only
    /// recovery readiness and the authenticator enrolment are left out when they can't be told.
    /// </summary>
    public async Task<OidcPersonClaims?> ReadAsync(
        DirectoryAccount account, OidcClient client, IReadOnlyList<string> scopes, bool emailVerified, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(scopes);
        var wantsProfile = scopes.Contains(OidcScopes.Profile, StringComparer.Ordinal);
        var wantsEmail = scopes.Contains(OidcScopes.Email, StringComparer.Ordinal);
        try
        {
            var claims = new JsonObject();
            var profile = wantsProfile || wantsEmail ? await accounts.ReadProfileAsUserAsync(account, cancellationToken) : null;
            if (wantsProfile && !await AddProfileAsync(claims, account, profile!, cancellationToken))
            {
                return Unread();
            }

            if (wantsEmail)
            {
                Add(claims, "email", profile!.Mail);
                claims["email_verified"] = emailVerified && !string.IsNullOrWhiteSpace(profile.Mail);
            }

            if (scopes.Contains(OidcScopes.Groups, StringComparer.Ordinal))
            {
                var groups = new JsonArray();
                foreach (var group in client.GroupClaimFilter.Select(group => group.Trim()).Where(group => group.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (await IsInAnyAsync(account, [group], cancellationToken) is not { } member)
                    {
                        return Unread();
                    }

                    if (member)
                    {
                        groups.Add(group);
                    }
                }

                claims["groups"] = groups;
            }

            return new OidcPersonClaims(claims, wantsProfile ? profile!.PhotoDataUrl : null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogUnread(logger, ex, account.SamAccountName, client.ClientId);
            return null;
        }

        OidcPersonClaims? Unread()
        {
            LogUnread(logger, null, account.SamAccountName, client.ClientId);
            return null;
        }
    }

    // False when whether the person has a role can't be told.
    private async Task<bool> AddProfileAsync(JsonObject claims, DirectoryAccount account, UserProfile profile, CancellationToken cancellationToken)
    {
        Add(claims, "name", account.DisplayName);
        Add(claims, "given_name", profile.GivenName);
        Add(claims, "family_name", profile.Surname);
        Add(claims, "preferred_username", account.SamAccountName);
        Add(claims, "upn", account.UserPrincipalName);
        if (profile.PasswordNeverExpires)
        {
            claims["ship_pwd_expires_at"] = "never";
        }
        else if (profile.PasswordExpires is { } expires)
        {
            claims["ship_pwd_expires_at"] = expires.ToUniversalTime().ToString("O");
        }

        var roles = new JsonArray();
        if (admins.CurrentOrNull() is { ConsoleEnabled: true } admin)
        {
            if (await IsInAnyAsync(account, [admin.Group!], cancellationToken) is not { } isAdmin)
            {
                return false;
            }

            if (isAdmin)
            {
                roles.Add("admin");
            }
        }

        if (helpdesk.CurrentOrNull() is { Enabled: true } helpers)
        {
            if (await IsInAnyAsync(account, helpers.GroupNames, cancellationToken) is not { } isHelper)
            {
                return false;
            }

            if (isHelper)
            {
                roles.Add("helpdesk");
            }
        }

        claims["ship_roles"] = roles;
        if (await RecoveryReadyAsync(account, cancellationToken) is { } ready)
        {
            claims["ship_recovery_ready"] = ready;
        }

        if (await MfaEnrolledAsync(account, cancellationToken) is { } enrolled)
        {
            claims["ship_mfa_enrolled"] = enrolled;
        }

        return true;
    }

    // As sign-in judges the app's allowed groups: null for a group that isn't found, is ambiguous or can't be read.
    private Task<bool?> IsInAnyAsync(DirectoryAccount account, IReadOnlyList<string> groups, CancellationToken cancellationToken) =>
        OidcIdTokenOperation.IsInAnyAsync(directory, recoveryDirectory, logger, account, groups, cancellationToken);

    private async Task<bool?> RecoveryReadyAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            var policy = profiles.Policy;
            if (!policy.Enabled)
            {
                return false;
            }

            if (await recoveryDirectory.FindRecoveryAccountBySidAsync(account.Sid, cancellationToken) is not { GroupSids: not null } found)
            {
                return null;
            }

            var match = await profiles.MatchAsync(found, policy, cancellationToken);
            if (match.Profile is not { } profile)
            {
                return match.Undecided ? null : false;
            }

            return await recovery.ReadinessAsync(found, profile, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogOptionalUnread(logger, ex, "recovery readiness", account.SamAccountName);
            return null;
        }
    }

    private async Task<bool?> MfaEnrolledAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            if (authenticators.PolicyOrNull is not { } policy)
            {
                return null;
            }

            if (!policy.Enabled)
            {
                return false;
            }

            var read = await authenticators.ReadWithoutSecretAsync(account, cancellationToken);
            return read.Unreadable ? null : read.Record is not null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogOptionalUnread(logger, ex, "authenticator enrolment", account.SamAccountName);
            return null;
        }
    }

    private static void Add(JsonObject claims, string name, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            claims[name] = value;
        }
    }

    [LoggerMessage(EventId = 8426, Level = LogLevel.Warning, Message = "The claims of {Account} for the app {Client} couldn't be read, so nothing was sent to the app.")]
    private static partial void LogUnread(ILogger logger, Exception? exception, string account, string client);

    [LoggerMessage(EventId = 8427, Level = LogLevel.Warning, Message = "The {Claim} of {Account} couldn't be read, so the app isn't told it.")]
    private static partial void LogOptionalUnread(ILogger logger, Exception exception, string claim, string account);
}
