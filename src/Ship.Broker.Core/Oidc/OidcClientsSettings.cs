using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// What Settings checks before saving the <c>OidcClients</c> section, beyond the section's own rules: no provider at all in
/// direct LDAP mode, where there's no key store (<see cref="IOidcKeyStore.IsAvailable"/>), and a client secret hash only
/// ever one the broker just made (<see cref="OidcClientSecrets"/>), so nobody chooses a secret by typing its hash.
/// </summary>
public sealed partial class OidcClientsCheck(IOidcKeyStore store, OidcClientSecrets secrets, ILogger<OidcClientsCheck> logger) : ISettingsCheck
{
    /// <summary>Why there's no provider in direct LDAP mode, for Settings and every refusal.</summary>
    public const string DirectLdapMessage =
        "Apps can't sign in with SHIP in direct LDAP mode. The container would hold both the directory's service account and the key " +
        "that signs for every app, so anyone who took it over could sign in to every app as anyone. Run the SHIP broker on a domain " +
        "controller to offer sign-in for apps.";

    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!string.Equals(change.Section, OidcClientsPolicy.SectionName, StringComparison.OrdinalIgnoreCase) || change.Policy is not OidcClientsPolicy policy)
        {
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([]);
        }

        if (!store.IsAvailable && (policy.Issuer is not null || policy.Clients.Count > 0))
        {
            LogRefusedDirectLdap(logger, change.Admin.Account.SamAccountName);
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([new SettingFieldError(nameof(OidcClientsPolicy.Issuer), DirectLdapMessage)]);
        }

        var previous = change.Previous as OidcClientsPolicy;
        var errors = new List<SettingFieldError>();
        for (var i = 0; i < policy.Clients.Count; i++)
        {
            if (policy.Clients[i] is { ClientSecretHash: { } hash } client &&
                !string.Equals(hash, previous?.Find(client.ClientId)?.ClientSecretHash, StringComparison.Ordinal) && !secrets.IsIssued(hash))
            {
                errors.Add(new SettingFieldError(
                    $"{nameof(OidcClientsPolicy.Clients)}[{i}].{nameof(OidcClient.ClientSecretHash)}",
                    "A client secret can only be one SHIP made, with New secret. To change an app's client ID, remove the app, save, and add it again."));
            }
        }

        return Task.FromResult<IReadOnlyList<SettingFieldError>>(errors);
    }

    [LoggerMessage(EventId = 8414, Level = LogLevel.Warning, Message = "{Admin} tried to turn on sign-in with SHIP for apps or register an app, which direct LDAP mode refuses.")]
    private static partial void LogRefusedDirectLdap(ILogger logger, string admin);
}

/// <summary>At the top of Settings, Apps in direct LDAP mode: why there's no provider.</summary>
public sealed class OidcClientsNotice(IOidcKeyStore store) : ISettingsNotice
{
    public string Section => OidcClientsPolicy.SectionName;

    public string? Warning => store.IsAvailable ? null : OidcClientsCheck.DirectLdapMessage;
}

/// <summary>
/// Audit events for the app registry, besides event 8001: an app added, changed or removed, a new client secret (never the
/// secret or its hash), and the issuer changed. Each names the admin.
/// </summary>
public sealed partial class OidcClientsAudit(OidcClientSecrets secrets, ILogger<OidcClientsAudit> logger) : ISettingsSaved
{
    public string Section => OidcClientsPolicy.SectionName;

    public void Saved(SettingsChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not OidcClientsPolicy after)
        {
            return;
        }

        var before = change.Previous as OidcClientsPolicy ?? new OidcClientsPolicy();
        var admin = change.Admin.Account.SamAccountName;
        if (!string.Equals(before.Issuer, after.Issuer, StringComparison.Ordinal))
        {
            LogIssuer(logger, admin, after.Issuer ?? "(none: the provider is off)");
        }

        foreach (var client in after.Clients.Where(client => client is not null))
        {
            if (client.ClientSecretHash is { } hash)
            {
                // Saved now, so it can't be saved again for another app.
                secrets.Forget(hash);
            }

            if (before.Find(client.ClientId) is not { } old)
            {
                if (logger.IsEnabled(LogLevel.Information))
                {
                    var redirectUris = string.Join(' ', client.RedirectUris);
                    var scopes = string.Join(' ', client.AllowedScopes);
                    var groups = Groups(client);
                    LogAdded(logger, admin, client.ClientId, client.Name, redirectUris, groups, scopes, client.RequireMfa);
                }

                if (client.ClientSecretHash is not null)
                {
                    LogNewSecret(logger, admin, client.ClientId);
                }

                if (client.DirectoryFeed)
                {
                    LogFeed(logger, admin, "on", client.ClientId, client.Name);
                }

                if (client.SessionActivity)
                {
                    LogSessionActivity(logger, admin, "on", client.ClientId, client.Name);
                }

                continue;
            }

            if (old.DirectoryFeed != client.DirectoryFeed)
            {
                LogFeed(logger, admin, client.DirectoryFeed ? "on" : "off", client.ClientId, client.Name);
            }

            if (old.SessionActivity != client.SessionActivity)
            {
                LogSessionActivity(logger, admin, client.SessionActivity ? "on" : "off", client.ClientId, client.Name);
            }

            if (Changed(old, client) is { Count: > 0 } changed && logger.IsEnabled(LogLevel.Information))
            {
                var names = string.Join(", ", changed);
                var groups = Groups(client);
                LogChanged(logger, admin, client.ClientId, names, groups, client.RequireMfa);
            }

            if (client.ClientSecretHash is not null && !string.Equals(old.ClientSecretHash, client.ClientSecretHash, StringComparison.Ordinal))
            {
                LogNewSecret(logger, admin, client.ClientId);
            }
        }

        foreach (var removed in before.Clients.Where(client => client is not null && after.Find(client.ClientId) is null))
        {
            LogRemoved(logger, admin, removed.ClientId, removed.Name);
        }
    }

    private static string Groups(OidcClient client) => client.AllowsEveryone ? "everyone" : string.Join(", ", client.AllowedGroups);

    // The names of what changed, never the hash.
    private static List<string> Changed(OidcClient old, OidcClient now)
    {
        var changed = new List<string>();
        if (!string.Equals(old.Name, now.Name, StringComparison.Ordinal))
        {
            changed.Add(nameof(OidcClient.Name));
        }

        foreach (var (name, a, b) in new[]
                 {
                     (nameof(OidcClient.RedirectUris), old.RedirectUris, now.RedirectUris),
                     (nameof(OidcClient.PostLogoutRedirectUris), old.PostLogoutRedirectUris, now.PostLogoutRedirectUris),
                     (nameof(OidcClient.AllowedGroups), old.AllowedGroups, now.AllowedGroups),
                     (nameof(OidcClient.AllowedScopes), old.AllowedScopes, now.AllowedScopes),
                     (nameof(OidcClient.GroupClaimFilter), old.GroupClaimFilter, now.GroupClaimFilter),
                 })
        {
            if (!a.SequenceEqual(b, StringComparer.Ordinal))
            {
                changed.Add(name);
            }
        }

        if (!string.Equals(old.BackchannelLogoutUri, now.BackchannelLogoutUri, StringComparison.Ordinal))
        {
            changed.Add(nameof(OidcClient.BackchannelLogoutUri));
        }

        if (old.RequireMfa != now.RequireMfa)
        {
            changed.Add(nameof(OidcClient.RequireMfa));
        }

        if (old.HomePortal != now.HomePortal)
        {
            changed.Add(nameof(OidcClient.HomePortal));
        }

        if (old.DirectoryFeed != now.DirectoryFeed)
        {
            changed.Add(nameof(OidcClient.DirectoryFeed));
        }

        if (old.SessionActivity != now.SessionActivity)
        {
            changed.Add(nameof(OidcClient.SessionActivity));
        }

        return changed;
    }

    [LoggerMessage(EventId = 8451, Level = LogLevel.Warning, Message = "{Admin} turned the read-only directory feed {State} for the app {Client} ({Name}). It reads the people and groups its sign-in shows it, with its own client secret; off ends access at its next token and its next read.")]
    private static partial void LogFeed(ILogger logger, string admin, string state, string client, string name);

    [LoggerMessage(EventId = 8460, Level = LogLevel.Warning, Message = "{Admin} turned \"Keep SHIP sign-ins alive\" {State} for the app {Client} ({Name}). With it on, the app's server may move the idle timer of sessions SHIP gave that app (never past their end, never a confirm); off stops it at the app's next call.")]
    private static partial void LogSessionActivity(ILogger logger, string admin, string state, string client, string name);

    [LoggerMessage(EventId = 8410, Level = LogLevel.Information, Message = "{Admin} registered the app {Client} ({Name}) to sign in with SHIP: redirect URIs {RedirectUris}, who may sign in: {Groups}, scopes {Scopes}, second factor required: {RequireMfa}.")]
    private static partial void LogAdded(ILogger logger, string admin, string client, string name, string redirectUris, string groups, string scopes, bool requireMfa);

    [LoggerMessage(EventId = 8411, Level = LogLevel.Information, Message = "{Admin} changed the app {Client}: {Changed}. Who may sign in now: {Groups}, second factor required: {RequireMfa}.")]
    private static partial void LogChanged(ILogger logger, string admin, string client, string changed, string groups, bool requireMfa);

    [LoggerMessage(EventId = 8412, Level = LogLevel.Information, Message = "{Admin} removed the app {Client} ({Name}): it can't sign anyone in with SHIP any more.")]
    private static partial void LogRemoved(ILogger logger, string admin, string client, string name);

    [LoggerMessage(EventId = 8413, Level = LogLevel.Information, Message = "{Admin} made a new client secret for the app {Client}. The old one stops working; only the new one's hash is kept.")]
    private static partial void LogNewSecret(ILogger logger, string admin, string client);

    [LoggerMessage(EventId = 8415, Level = LogLevel.Information, Message = "{Admin} set SHIP's OpenID Connect issuer to {Issuer}.")]
    private static partial void LogIssuer(ILogger logger, string admin, string issuer);
}
