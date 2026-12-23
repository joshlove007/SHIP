using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>Wiring for the S7 operations; separate from the S6 authorization operations.</summary>
public static class OidcUserInfoServices
{
    public static IServiceCollection AddOidcUserInfoOperations(this IServiceCollection services)
    {
        services.AddSingleton<IBrokerOperation, OidcUserInfoOperation>();
        services.AddSingleton<IBrokerOperation, OidcLogoutOperation>();
        return services;
    }
}

/// <summary>Directory-backed claims for an opaque portal access token. The portal, never the app, supplies the subject.</summary>
public sealed class OidcUserInfoOperation(
    IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, IAccountDirectory accounts, IAdminDirectory groups,
    IOptionsMonitor<AdminPolicy> admins, IOptionsMonitor<HelpdeskPolicy> helpdesk, IRecoveryDirectory recovery,
    RecoveryProfiles profiles, RecoveryFlow flow, Authenticators authenticators) : IBrokerOperation
{
    public string Name => OidcUserInfoOperations.UserInfo;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcUserInfoRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } || input.Scopes is not { Count: > 0 and <= OidcIdTokenRequest.MaxScopes } ||
            !Guid.TryParseExact(input.Subject, "D", out var id) || id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }
        return await ReadAsync(request, input, id, cancellationToken);
    }
    /// <summary>Optional S7 wiring for the signed ID token: the broker owns every claim, as it does for userinfo.</summary>
    public async Task<bool> AddToTokenAsync(BrokerRequest request, JsonObject target, string clientId, string subject, IReadOnlyList<string> scopes, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(subject, "D", out var id) || !scopes.Any(scope => scope is OidcScopes.Profile or OidcScopes.Email or OidcScopes.Groups))
        {
            return true;
        }
        var response = await ReadAsync(request, new OidcUserInfoRequest(clientId, subject, scopes), id, cancellationToken);
        if (!response.Success || response.PayloadAs<OidcUserInfoResult>() is not { } result)
        {
            return false;
        }
        foreach (var (name, value) in result.Claims)
        {
            if (name != "sub")
            {
                target[name] = value?.DeepClone();
            }
        }
        return true;
    }
    private async Task<BrokerResponse> ReadAsync(BrokerRequest request, OidcUserInfoRequest input, Guid id, CancellationToken cancellationToken)
    {
        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refusal) return refusal;
        if (settings!.Find(input.ClientId) is not { } client) return BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "This app isn't registered.");
        if (!input.Scopes.Contains(OidcScopes.OpenId, StringComparer.Ordinal) ||
            input.Scopes.Any(scope => scope is null || !client.AllowedScopes.Contains(scope, StringComparer.Ordinal)))
        {
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidScope, "This app may not ask for these scopes.");
        }
        var account = await accounts.FindByObjectGuidAsync(id, cancellationToken);
        if (account is null || account.ObjectGuid != id || !AccountPolicy.CanSignIn(account)) return BrokerResponse.Fail(request.Id, OidcErrorCodes.AccessDenied, "This account may no longer use SHIP.");
        var allowed = client.AllowsEveryone ? true : await InAnyAsync(account, client.AllowedGroups, cancellationToken);
        if (allowed != true)
        {
            return allowed is null
                ? BrokerResponse.Fail(request.Id, OidcErrorCodes.TemporarilyUnavailable, "The app's groups couldn't be read.")
                : BrokerResponse.Fail(request.Id, OidcErrorCodes.AccessDenied, "This account may not use this app.");
        }
        var claims = new JsonObject { ["sub"] = id.ToString("D") };
        UserProfile? profile = null;
        if (input.Scopes.Contains(OidcScopes.Profile, StringComparer.Ordinal) || input.Scopes.Contains(OidcScopes.Email, StringComparer.Ordinal)) profile = await accounts.ReadProfileAsUserAsync(account, cancellationToken);
        if (input.Scopes.Contains(OidcScopes.Profile, StringComparer.Ordinal))
        {
            Add(claims, "name", account.DisplayName);
            Add(claims, "given_name", profile!.GivenName);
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
            claims["ship_roles"] = new JsonArray([.. (await RolesAsync(account, cancellationToken)).Select(role => (JsonNode)JsonValue.Create(role))]);
            var ready = await RecoveryReadyAsync(account, cancellationToken);
            if (ready is { } readyValue) claims["ship_recovery_ready"] = readyValue;
            var enrolled = await MfaEnrolledAsync(account, cancellationToken);
            if (enrolled is { } enrolledValue) claims["ship_mfa_enrolled"] = enrolledValue;
        }
        if (input.Scopes.Contains(OidcScopes.Email, StringComparer.Ordinal))
        {
            Add(claims, "email", profile!.Mail);
            claims["email_verified"] = settings.EmailVerified && !string.IsNullOrWhiteSpace(profile.Mail);
        }
        if (input.Scopes.Contains(OidcScopes.Groups, StringComparer.Ordinal))
        {
            var names = client.GroupClaimFilter.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var matched = new List<string>();
            var cut = names.Count > 150;
            foreach (var group in names.Take(150))
            {
                try
                {
                    if (await groups.IsMemberOfGroupAsync(account, group, cancellationToken))
                    {
                        matched.Add(group);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    cut = true;
                    break;
                }
            }
            claims["groups"] = new JsonArray([.. (cut ? [] : matched).Select(group => (JsonNode)JsonValue.Create(group))]);
            if (cut) claims["_ship_groups_truncated"] = true;
        }
        return BrokerResponse.Ok(request.Id, new OidcUserInfoResult(claims,
            input.Scopes.Contains(OidcScopes.Profile, StringComparer.Ordinal) ? profile?.PhotoDataUrl : null));
    }
    private async Task<bool?> InAnyAsync(DirectoryAccount account, IReadOnlyList<string> names, CancellationToken cancellationToken)
    {
        var unread = false;
        foreach (var name in names.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (await groups.IsMemberOfGroupAsync(account, name, cancellationToken)) return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                unread = true;
            }
        }
        return unread ? null : false;
    }
    private async Task<List<string>> RolesAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        var roles = new List<string>();
        if (admins.CurrentOrNull() is { ConsoleEnabled: true } admin && await InAnyAsync(account, [admin.Group!], cancellationToken) == true) roles.Add("admin");
        if (helpdesk.CurrentOrNull() is { Enabled: true } current && await InAnyAsync(account, current.GroupNames, cancellationToken) == true) roles.Add("helpdesk");
        return roles;
    }
    private async Task<bool?> RecoveryReadyAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            var policy = profiles.Policy;
            if (!policy.Enabled) return false;
            if (await recovery.FindRecoveryAccountBySidAsync(account.Sid, cancellationToken) is not { } found) return null;
            var match = await profiles.MatchAsync(found, policy, cancellationToken);
            if (match.Profile is not { } profile) return match.Undecided ? null : false;
            var email = flow.CanUseEmail(found, profile);
            var questions = await flow.QuestionsAsync(found, profile, cancellationToken) is not null;
            var authenticator = await flow.HasAuthenticatorAsync(found, profile, cancellationToken);
            var push = await flow.PushDestinationAsync(found, profile, cancellationToken) is not null;
            return profile.Next(email, questions, email, questions, authenticator, authenticator, push, push) == RecoveryStep.Done;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }
    private async Task<bool?> MfaEnrolledAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            if (authenticators.PolicyOrNull is not { } policy) return null;
            if (!policy.Enabled) return false;
            var read = await authenticators.ReadWithoutSecretAsync(account, cancellationToken);
            return read.Unreadable ? null : read.Record is not null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }
    private static void Add(JsonObject claims, string name, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value)) claims[name] = value;
    }
}
/// <summary>Checks an RP-initiated logout hint and exact registered destination before the portal may clear a session.</summary>
public sealed class OidcLogoutOperation(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, OidcKeyRing keys) : IBrokerOperation
{
    public string Name => OidcUserInfoOperations.Logout;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcLogoutRequest>(request, out var input) ||
            input.ClientId is { } id && (id.Length is 0 or > OidcClient.MaxClientIdLength || id.Any(char.IsControl)) ||
            input.IdTokenHint is { } hint && (hint.Length is 0 or > OidcIdTokenRequest.MaxHintLength) ||
            input.PostLogoutRedirectUri is { } uri && (uri.Length is 0 or > OidcIdTokenRequest.MaxRedirectUriLength))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }
        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refusal) return Task.FromResult(refusal);
        var clientId = input.ClientId ?? (input.IdTokenHint is { } token ? Audience(token) : null);
        if (input.PostLogoutRedirectUri is not null && clientId is null)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidRedirectUri, "Name the registered app for this logout URI."));
        }
        var client = clientId is null ? null : settings!.Find(clientId);
        if (clientId is not null && client is null) return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "This app isn't registered."));
        string? subject = null;
        if (input.IdTokenHint is { } idToken)
        {
            try
            {
                subject = client is null ? null : OidcAuthorizeRules.HintSubject(keys, settings!.Issuer!, client.ClientId, idToken);
                if (subject is null || (input.ClientId is not null && Audience(idToken) is { } audience && audience != input.ClientId))
                {
                    return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidHint, "The hint isn't an ID token SHIP signed for this app."));
                }
            }
            catch (OidcKeyException ex)
            {
                return Task.FromResult(BrokerResponse.Fail(request.Id, ex.ErrorCode, ex.Message));
            }
        }
        if (input.PostLogoutRedirectUri is { } redirect && client?.PostLogoutRedirectUris.Contains(redirect, StringComparer.Ordinal) != true)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidRedirectUri, "This logout URI wasn't registered exactly."));
        }
        return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcLogoutResult(subject, client?.ClientId, input.PostLogoutRedirectUri)));
    }
    private static string? Audience(string hint)
    {
        try
        {
            var parts = hint.Split('.');
            if (parts.Length != 3) return null;
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            if (payload.RootElement.ValueKind != JsonValueKind.Object || !payload.RootElement.TryGetProperty("aud", out var aud))
            {
                return null;
            }
            return aud.ValueKind == JsonValueKind.String ? aud.GetString()
                : aud.ValueKind == JsonValueKind.Array && aud.GetArrayLength() == 1 && aud[0].ValueKind == JsonValueKind.String ? aud[0].GetString() : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
