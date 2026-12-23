using System.Buffers.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>Wiring for userinfo and sign-out, and for the claims and proofs that sign-in shares with them.</summary>
public static class OidcUserInfoServices
{
    public static IServiceCollection AddOidcUserInfoOperations(this IServiceCollection services)
    {
        services.AddSingleton<OidcClaims>();
        services.AddSingleton<OidcUserInfoProofs>();
        services.AddSingleton<IBrokerOperation, OidcUserInfoOperation>();
        services.AddSingleton<IBrokerOperation, OidcLogoutOperation>();
        return services;
    }
}

/// <summary>
/// <see cref="OidcUserInfoOperations.UserInfo"/>. The portal holds the app's access token and may itself be compromised, so
/// its word for who to read isn't enough: nothing is read without the proof the broker issued when it signed that person's
/// ID token for that app and those scopes. The account, the app's groups and the claims are then read as they are now.
/// </summary>
public sealed partial class OidcUserInfoOperation(
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    OidcUserInfoProofs proofs,
    IAccountDirectory accounts,
    IAdminDirectory directory,
    IRecoveryDirectory groupLookup,
    OidcClaims claims,
    ILogger<OidcUserInfoOperation> logger) : IBrokerOperation
{
    public string Name => OidcUserInfoOperations.UserInfo;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcUserInfoRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } || input.ClientId.Any(char.IsControl) ||
            input.Scopes is not { Count: > 0 and <= OidcIdTokenRequest.MaxScopes } ||
            !Guid.TryParseExact(input.Subject, "D", out var id) || id == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return refused;
        }

        var subject = id.ToString("D");
        if (!proofs.Allows(input.Proof, subject, input.ClientId, input.Scopes))
        {
            LogNoProof(logger, input.ClientId);
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidUserInfoProof, "SHIP has no sign-in for this request.");
        }

        if (settings!.Find(input.ClientId) is not { } client)
        {
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "This app isn't registered.");
        }

        if (!input.Scopes.Contains(OidcScopes.OpenId, StringComparer.Ordinal) ||
            input.Scopes.Any(scope => !client.AllowedScopes.Contains(scope, StringComparer.Ordinal)))
        {
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidScope, "This app may not ask for these scopes.");
        }

        DirectoryAccount? account;
        try
        {
            account = await accounts.FindByObjectGuidAsync(id, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            OidcIdTokenOperation.LogMembershipUnknown(logger, ex, subject, "the account");
            return Unread(request);
        }

        // A status that couldn't be read is never a "no".
        if (account is { StatusUnreadable: true } or { ObjectGuid: null })
        {
            return Unread(request);
        }

        if (account is null || account.ObjectGuid != id || !AccountPolicy.CanSignIn(account))
        {
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.AccessDenied, "This account may no longer use SHIP.");
        }

        if (!client.AllowsEveryone)
        {
            var allowed = await OidcIdTokenOperation.IsInAnyAsync(directory, groupLookup, logger, account, client.AllowedGroups, cancellationToken);
            if (allowed != true)
            {
                return allowed is null
                    ? Unread(request)
                    : BrokerResponse.Fail(request.Id, OidcErrorCodes.AccessDenied, "This account may not use this app.");
            }
        }

        if (await claims.ReadAsync(account, client, input.Scopes, settings.EmailVerified, cancellationToken) is not { } person)
        {
            return Unread(request);
        }

        person.Claims["sub"] = subject;
        return BrokerResponse.Ok(request.Id, new OidcUserInfoResult(person.Claims, person.PhotoDataUrl));
    }

    private static BrokerResponse Unread(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, OidcErrorCodes.TemporarilyUnavailable, "SHIP couldn't read the account just now.");

    [LoggerMessage(EventId = 8425, Level = LogLevel.Warning, Message = "Userinfo for the app {Client} was refused: SHIP issued no sign-in for this person, app and scopes, or it has expired.")]
    private static partial void LogNoProof(ILogger logger, string client);
}

/// <summary>
/// <see cref="OidcUserInfoOperations.Logout"/>: checks an app's sign-out request, its hint and its exactly registered
/// destination, before the portal may end a session or send anyone anywhere.
/// </summary>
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

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        // The hint's aud only says which app to check it against; the signature check below is what counts.
        var clientId = input.ClientId ?? (input.IdTokenHint is { } token ? Audience(token) : null);
        if (input.PostLogoutRedirectUri is not null && clientId is null)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidRedirectUri, "Name the registered app for this logout URI."));
        }

        var client = clientId is null ? null : settings!.Find(clientId);
        if (clientId is not null && client is null)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "This app isn't registered."));
        }

        string? subject = null;
        if (input.IdTokenHint is { } idToken)
        {
            try
            {
                subject = client is null ? null : OidcAuthorizeRules.HintSubject(keys, settings!.Issuer!, client.ClientId, idToken);
                if (subject is null)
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
            if (parts.Length != 3)
            {
                return null;
            }

            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            if (payload.RootElement.ValueKind != JsonValueKind.Object || !payload.RootElement.TryGetProperty("aud", out var aud))
            {
                return null;
            }

            if (aud.ValueKind == JsonValueKind.Array && aud.GetArrayLength() == 1)
            {
                aud = aud[0];
            }

            return aud.ValueKind == JsonValueKind.String ? aud.GetString() : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
