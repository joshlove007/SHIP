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
    /// The claims for <paramref name="scopes"/>, or null when the profile, the roles or a group couldn't be read: the answer
    /// is then <c>temporarily_unavailable</c>, never a claim that's silently missing. Only recovery readiness and the
    /// authenticator enrolment are left out when they can't be told.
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
            if (wantsProfile)
            {
                await AddProfileAsync(claims, account, profile!, cancellationToken);
            }

            if (wantsEmail)
            {
                Add(claims, "email", profile!.Mail);
                claims["email_verified"] = emailVerified && !string.IsNullOrWhiteSpace(profile.Mail);
            }

            if (scopes.Contains(OidcScopes.Groups, StringComparer.Ordinal))
            {
                var groups = new JsonArray();
                foreach (var group in Names(client.GroupClaimFilter))
                {
                    if (await directory.IsMemberOfGroupAsync(account, group, cancellationToken))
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
    }

    private async Task AddProfileAsync(JsonObject claims, DirectoryAccount account, UserProfile profile, CancellationToken cancellationToken)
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
        if (admins.CurrentOrNull() is { ConsoleEnabled: true } admin && await InAnyAsync(account, [admin.Group!], cancellationToken))
        {
            roles.Add("admin");
        }

        if (helpdesk.CurrentOrNull() is { Enabled: true } helpers && await InAnyAsync(account, helpers.GroupNames, cancellationToken))
        {
            roles.Add("helpdesk");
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
    }

    private async Task<bool> InAnyAsync(DirectoryAccount account, IReadOnlyList<string> groups, CancellationToken cancellationToken)
    {
        foreach (var group in Names(groups))
        {
            if (await directory.IsMemberOfGroupAsync(account, group, cancellationToken))
            {
                return true;
            }
        }

        return false;
    }

    private async Task<bool?> RecoveryReadyAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            var policy = profiles.Policy;
            if (!policy.Enabled)
            {
                return false;
            }

            if (await recoveryDirectory.FindRecoveryAccountBySidAsync(account.Sid, cancellationToken) is not { } found)
            {
                return null;
            }

            var match = await profiles.MatchAsync(found, policy, cancellationToken);
            if (match.Profile is not { } profile)
            {
                return match.Undecided ? null : false;
            }

            var email = recovery.CanUseEmail(found, profile);
            var questions = await recovery.QuestionsAsync(found, profile, cancellationToken) is not null;
            var authenticator = await recovery.HasAuthenticatorAsync(found, profile, cancellationToken);
            var push = await recovery.PushDestinationAsync(found, profile, cancellationToken) is not null;
            return profile.Next(email, questions, email, questions, authenticator, authenticator, push, push) == RecoveryStep.Done;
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

    private static IEnumerable<string> Names(IEnumerable<string> groups) =>
        groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).Distinct(StringComparer.OrdinalIgnoreCase);

    private static void Add(JsonObject claims, string name, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            claims[name] = value;
        }
    }

    [LoggerMessage(EventId = 8426, Level = LogLevel.Warning, Message = "The claims of {Account} for the app {Client} couldn't be read, so nothing was sent to the app.")]
    private static partial void LogUnread(ILogger logger, Exception exception, string account, string client);

    [LoggerMessage(EventId = 8427, Level = LogLevel.Warning, Message = "The {Claim} of {Account} couldn't be read, so the app isn't told it.")]
    private static partial void LogOptionalUnread(ILogger logger, Exception exception, string claim, string account);
}
