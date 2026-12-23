using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.SignIdToken"/>: an ID token for the session's account and a registered app. This is the only
/// way anything is signed with the provider's key, and it signs only what it builds itself: the header is fixed
/// (RS256, JWT, the current key), the issuer is the broker's own setting, the subject is the objectGUID from the broker's own
/// session ticket, and the app must be registered, with a secret, and allow the account. A portal can name an app and pass
/// on the app's nonce, <c>max_age</c> and <c>acr_values</c>; a request with anything more is refused, never trimmed.
/// </summary>
/// <remarks>
/// This release has no authorization endpoint yet: the operation exists for the next one (S6), which adds the profile,
/// email and group claims (S7) here, from the same ticket and registration.
/// </remarks>
public sealed partial class OidcIdTokenOperation(
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    OidcKeyRing keys,
    SessionResolver sessions,
    IAdminDirectory directory,
    IEntraDirectory accounts,
    TimeProvider time,
    ILogger<OidcIdTokenOperation> logger) : IBrokerOperation
{
    /// <summary>The <c>acr</c> for a session that proved a second factor, and what <c>acr_values</c> asks for one with.</summary>
    public const string AcrMfa = "mfa";

    /// <summary>The <c>acr</c> for a session that proved only a password (or a Microsoft sign-in without trusted MFA).</summary>
    public const string AcrPassword = "pwd";

    private const long MaxMaxAgeSeconds = 10L * 365 * 24 * 3600;

    public string Name => OidcOperations.SignIdToken;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        // OidcIdTokenRequest refuses unknown members, so a payload carrying claims or a header never gets this far.
        if (!BrokerRequests.TryRead<OidcIdTokenRequest>(request, out var input) || !IsValid(input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return refused;
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        var ticket = session.Ticket;
        if (settings!.Find(input.ClientId) is not { ClientSecretHash: not null } client)
        {
            return Refuse(request, OidcErrorCodes.UnknownClient, account, input.ClientId, "no app with that client ID has a secret");
        }

        if ((ticket.ObjectGuid ?? account.ObjectGuid) is not { } objectGuid || objectGuid == Guid.Empty)
        {
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "the account's objectGUID couldn't be read");
        }

        // No password logon happens here, so what Windows would check at one (expiry, lockout, password) is read now, as
        // for a Microsoft sign-in: a ticket outlives an account that expires or locks after it was issued.
        var now = time.GetUtcNow();
        EntraAccountState? state;
        try
        {
            state = await accounts.GetAccountStateAsync(account, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogMembershipUnknown(logger, ex, account.SamAccountName, "account state");
            state = null;
        }

        if (state is null)
        {
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "the account's state (expiry, lockout, password) couldn't be read");
        }

        if ((state.AccountExpires is { } expiresAt && expiresAt <= now) || state.LockedOut)
        {
            return Refuse(request, OidcErrorCodes.AccessDenied, account, client.ClientId, state.LockedOut ? "the account is locked out" : "the account has expired");
        }

        if (state.PasswordExpired || state.MustChangePassword)
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "the password must be changed first");
        }

        if (!client.AllowsEveryone)
        {
            bool? allowed;
            try
            {
                allowed = await IsInAnyAsync(account, client.AllowedGroups, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogMembershipUnknown(logger, ex, account.SamAccountName, client.ClientId);
                allowed = null;
            }

            if (allowed != true)
            {
                return allowed is null
                    ? Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "membership of the app's groups couldn't be read")
                    : Refuse(request, OidcErrorCodes.AccessDenied, account, client.ClientId, "not in the app's allowed groups");
            }
        }

        // Tickets keep whole seconds, so ages are compared in whole seconds too: max_age=0 is met by a sign-in this second.
        var nowSeconds = now.ToUnixTimeSeconds();
        if (input.MaxAge is { } maxAge && (ticket.SignedInAt is not { } signedInAt || nowSeconds - signedInAt.ToUnixTimeSeconds() > maxAge))
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "the sign-in is older than max_age");
        }

        var wantsMfa = client.RequireMfa || input.AcrValues?.Contains(AcrMfa, StringComparer.Ordinal) == true;
        if (wantsMfa && (!ticket.HasMfa || (input.MaxAge is { } mfaAge && (ticket.MfaAt is not { } mfaAt || nowSeconds - mfaAt.ToUnixTimeSeconds() > mfaAge))))
        {
            return Refuse(request, OidcErrorCodes.InteractionRequired, account, client.ClientId, "a second factor is needed and the session hasn't proved one");
        }

        var expires = now + OidcKeyRing.IdTokenLifetime;
        var claims = new JsonObject
        {
            ["iss"] = settings.Issuer,
            ["sub"] = objectGuid.ToString("D"),
            ["aud"] = client.ClientId,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = expires.ToUnixTimeSeconds(),
            ["nonce"] = input.Nonce,
            ["amr"] = new JsonArray([.. ticket.Amr.Select(method => (JsonNode)JsonValue.Create(method))]),
            ["acr"] = ticket.HasMfa ? AcrMfa : AcrPassword,
        };
        if (ticket.SignedInAt is { } authTime)
        {
            claims["auth_time"] = authTime.ToUnixTimeSeconds();
        }

        // TODO(S7): profile, email and groups claims (filtered by GroupClaimFilter, cut at 150 with _ship_groups_truncated), from the directory as the broker reads it.
        try
        {
            var (token, kid) = keys.Sign(claims);
            LogSigned(logger, account.SamAccountName, client.ClientId, kid);
            return BrokerResponse.Ok(request.Id, new OidcIdTokenResult(token, kid, expires));
        }
        catch (OidcKeyException ex)
        {
            return Refuse(request, ex.ErrorCode, account, client.ClientId, ex.Message);
        }
    }

    private static bool IsValid(OidcIdTokenRequest input) =>
        input.Session is not null &&
        input.ClientId is { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId && !clientId.Any(char.IsControl) &&
        input.Nonce is { Length: > 0 and <= OidcIdTokenRequest.MaxNonceLength } nonce && !nonce.Any(char.IsControl) &&
        input.MaxAge is null or (>= 0 and <= MaxMaxAgeSeconds) &&
        (input.AcrValues is null || (input.AcrValues.Count <= OidcIdTokenRequest.MaxAcrValues && input.AcrValues.All(value => value is { Length: > 0 and <= 32 })));

    // True when a member of any group, false when of none, null when one couldn't be read and none said yes: unread is never "no".
    private async Task<bool?> IsInAnyAsync(DirectoryAccount account, IReadOnlyList<string> groups, CancellationToken cancellationToken)
    {
        var unknown = false;
        foreach (var group in groups.Select(group => group.Trim()).Where(group => group.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (await directory.IsMemberOfGroupAsync(account, group, cancellationToken))
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogMembershipUnknown(logger, ex, account.SamAccountName, group);
                unknown = true;
            }
        }

        return unknown ? null : false;
    }

    private BrokerResponse Refuse(BrokerRequest request, string errorCode, DirectoryAccount account, string client, string reason)
    {
        LogRefused(logger, account.SamAccountName, client, reason);
        return BrokerResponse.Fail(request.Id, errorCode, $"SHIP didn't sign in to this app: {reason}.");
    }

    [LoggerMessage(EventId = 8420, Level = LogLevel.Information, Message = "Signed an ID token for {Account} to the app {Client}, with the key {KeyId}.")]
    private static partial void LogSigned(ILogger logger, string account, string client, string keyId);

    [LoggerMessage(EventId = 8421, Level = LogLevel.Warning, Message = "No ID token for {Account} to the app {Client}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string client, string reason);

    [LoggerMessage(EventId = 8422, Level = LogLevel.Warning, Message = "Whether {Account} may use an app couldn't be read ({Subject}), so no ID token was signed.")]
    private static partial void LogMembershipUnknown(ILogger logger, Exception exception, string account, string subject);
}
