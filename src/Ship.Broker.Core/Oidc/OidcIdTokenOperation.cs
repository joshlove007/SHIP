using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.SignIdToken"/>: an ID token for the session's account and a registered app. This is the only
/// way anything is signed with the provider's key, and it signs only what it builds itself: the header is fixed
/// (RS256, JWT, the current key), the issuer is the broker's own setting, the subject is the objectGUID from the broker's own
/// session ticket, and the app must be registered, with a secret, and allow the account. A portal can name an app and pass
/// on the app's redirect URI, scopes, nonce, <c>max_age</c>, <c>acr_values</c> and <c>id_token_hint</c>; a request with
/// anything more is refused, never trimmed.
/// </summary>
/// <remarks>
/// The answers follow the suite sign-in profile's renewal rules (§2.7) in their order: a hint that isn't this provider's for
/// the app, then no session, then a session for someone other than the hint's <c>sub</c> (the person isn't looked at), then a
/// status that can't be read (never a "no"), then a status read as "no" (deleted, disabled, expired, not allowed), then
/// <c>max_age</c>, then the second factor. Only then are the granted scopes' claims read (<see cref="OidcClaims"/>) and the
/// proof userinfo needs issued (<see cref="OidcUserInfoProofs"/>).
/// </remarks>
public sealed partial class OidcIdTokenOperation(
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    OidcKeyRing keys,
    SessionTicketService tickets,
    IAccountDirectory people,
    IAdminDirectory directory,
    IRecoveryDirectory groupLookup,
    IEntraDirectory accounts,
    OidcClaims personClaims,
    OidcUserInfoProofs proofs,
    TimeProvider time,
    ILogger<OidcIdTokenOperation> logger) : IBrokerOperation
{
    /// <summary>The <c>acr</c> for a session that proved a second factor, and what <c>acr_values</c> asks for one with.</summary>
    public const string AcrMfa = "mfa";

    /// <summary>The <c>acr</c> for a session that proved only a password (or a Microsoft sign-in without trusted MFA).</summary>
    public const string AcrPassword = "pwd";

    private const long MaxMaxAgeSeconds = 10L * 365 * 24 * 3600;

    // Room for Microsoft's clock against the broker's when judging a Microsoft sign-in's time against the demand.
    private const long FirstProofClockAllowanceSeconds = 5;

    // An app gets the token back as id_token_hint (at most MaxHintLength), usually in an address that has to hold the rest of
    // the request too.
    private const int MaxIdTokenLength = OidcIdTokenRequest.MaxHintLength - 2048;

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

        var (registered, error) = OidcAuthorizeRules.Check(settings!, input.ClientId, input.RedirectUri, input.Scopes);
        if (error is not null || registered is not { } client)
        {
            return Refuse(request, error ?? OidcErrorCodes.UnknownClient, null, input.ClientId, error == OidcErrorCodes.InvalidScope ? "scopes the app may not have" : "no such app, or a redirect URI it didn't register");
        }

        // Rule 1: a hint has to be this provider's, for this app, before anything about the session counts.
        string? hintSubject = null;
        try
        {
            if (input.IdTokenHint is { } hint && (hintSubject = OidcAuthorizeRules.HintSubject(keys, settings!.Issuer!, client.ClientId, hint)) is null)
            {
                return Refuse(request, OidcErrorCodes.InvalidHint, null, client.ClientId, "the id_token_hint isn't one SHIP signed for this app");
            }
        }
        catch (OidcKeyException ex)
        {
            return Refuse(request, ex.ErrorCode, null, client.ClientId, ex.Message);
        }

        // Rule 2: no session.
        if (input.Session is null || tickets.Validate(input.Session.Ticket, input.Session.PortalSessionId) is not { } ticket)
        {
            return SessionResolver.InvalidSession(request);
        }

        // Rule 3: someone else is signed in to SHIP in this browser. Their account isn't looked at for this app. An older
        // ticket that doesn't record the objectGUID can't show it's the hint's person, so it signs in again: never judged.
        if (hintSubject is not null && (ticket.ObjectGuid is not { } ticketGuid || !string.Equals(ticketGuid.ToString("D"), hintSubject, StringComparison.OrdinalIgnoreCase)))
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, null, client.ClientId,
                ticket.ObjectGuid is null ? "the session doesn't say whose it is, so it can't be matched to the hint" : "someone other than the hint's subject is signed in");
        }

        // Rules 4 and 5: the account as the directory says now. A lookup that fails is never a "no"; one that finds nothing is.
        DirectoryAccount? account;
        try
        {
            account = await people.FindBySidAsync(ticket.Sid, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogMembershipUnknown(logger, ex, ticket.SamAccountName, "the account");
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, null, client.ClientId, "the account couldn't be read");
        }

        // A status that couldn't be read is never a "no": that would end every session of the person (§2.7, rule 4).
        if (account is { StatusUnreadable: true })
        {
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "the account's status couldn't be read");
        }

        if (account is null || !AccountPolicy.CanSignIn(account) ||
            (ticket.ObjectGuid is { } issuedFor && account.ObjectGuid is { } current && issuedFor != current))
        {
            return Refuse(request, OidcErrorCodes.AccessDenied, null, client.ClientId, $"{ticket.SamAccountName} no longer exists or may not sign in");
        }

        AuditScope.SetActor(account);
        if ((ticket.ObjectGuid ?? account.ObjectGuid) is not { } objectGuid || objectGuid == Guid.Empty)
        {
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "the account's objectGUID couldn't be read");
        }

        if (hintSubject is not null && !string.Equals(objectGuid.ToString("D"), hintSubject, StringComparison.OrdinalIgnoreCase))
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "someone other than the hint's subject is signed in");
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
                allowed = await IsInAnyAsync(directory, groupLookup, logger, account, client.AllowedGroups, cancellationToken);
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

        // Every ID token carries auth_time (suite sign-in profile 1.2), so a session that doesn't know when the person signed in (a
        // Microsoft sign-in without Entra's auth_time claim) can't get one: guessing would let an old sign-in look new.
        if (ticket.AuthTime is not { } authTime)
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "the session doesn't know when the person signed in (Entra sent no auth_time)");
        }

        // Tickets keep whole seconds, so ages are compared in whole seconds too. max_age=0 asks for a sign-in made for this
        // request, which a ticket can't show (even one from this second): the portal signs the person in again and then asks
        // with the time since.
        var nowSeconds = now.ToUnixTimeSeconds();
        if (input.MaxAge is { } maxAge && (maxAge == 0 || nowSeconds - authTime.ToUnixTimeSeconds() > maxAge))
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "the sign-in is older than max_age");
        }

        // A new sign-in was demanded: its first proof (the password, or Microsoft's sign-in) has to be newer than the demand too.
        // The check above goes by the finished sign-in, and a code entered after the demand moves that, which must not make a
        // Microsoft sign-in from before the demand count as new. An unknown first proof never does.
        if (input.SignedInWithin is { } within &&
            (ticket.SignedInAt is not { } firstProof || nowSeconds - firstProof.ToUnixTimeSeconds() > within + FirstProofClockAllowanceSeconds))
        {
            return Refuse(request, OidcErrorCodes.LoginRequired, account, client.ClientId, "the first step of the sign-in was made before the app asked for a new one");
        }

        var wantsMfa = client.RequireMfa || input.AcrValues?.Contains(AcrMfa, StringComparer.Ordinal) == true;
        if (wantsMfa && (!ticket.HasMfa || (input.MaxAge is { } mfaAge && (ticket.MfaAt is not { } mfaAt || nowSeconds - mfaAt.ToUnixTimeSeconds() > mfaAge))))
        {
            return Refuse(request, OidcErrorCodes.InteractionRequired, account, client.ClientId, "a second factor is needed and the session hasn't proved one");
        }

        if (await personClaims.ReadAsync(account, client, input.Scopes, settings!.EmailVerified, cancellationToken) is not { } person)
        {
            return Refuse(request, OidcErrorCodes.TemporarilyUnavailable, account, client.ClientId, "the details the app asked for couldn't be read");
        }

        var expires = now + OidcKeyRing.IdTokenLifetime;
        var claims = new JsonObject
        {
            ["iss"] = settings!.Issuer,
            ["sub"] = objectGuid.ToString("D"),
            ["aud"] = client.ClientId,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = expires.ToUnixTimeSeconds(),
            ["nonce"] = input.Nonce,
            ["amr"] = new JsonArray([.. ticket.Amr.Select(method => (JsonNode)JsonValue.Create(method))]),
            ["acr"] = ticket.HasMfa ? AcrMfa : AcrPassword,
            ["auth_time"] = authTime.ToUnixTimeSeconds(),
            // The same for every app this session signs in to, and in the logout token when it ends (Back-Channel Logout §2.1).
            ["sid"] = OidcSessionIds.ForPortalSession(input.Session.PortalSessionId),
        };

        foreach (var (name, value) in person.Claims)
        {
            claims[name] = value?.DeepClone();
        }

        try
        {
            var (token, kid) = keys.Sign(claims);
            string? leftOut = null;
            // Never part of a list: a missing group could read as a lower role.
            if (token.Length > MaxIdTokenLength && claims["groups"] is JsonArray { Count: > 0 })
            {
                claims["groups"] = new JsonArray();
                claims["_ship_groups_truncated"] = true;
                leftOut = "the groups were";
                (token, kid) = keys.Sign(claims);
            }

            // Then everything about the person but who they are. What's left is bounded (the nonce at most), so it fits.
            if (token.Length > MaxIdTokenLength)
            {
                foreach (var name in person.Claims.Select(claim => claim.Key).Where(name => name != "groups"))
                {
                    claims.Remove(name);
                }

                leftOut = leftOut is null ? "the profile and email claims were" : "the groups, profile and email claims were";
                (token, kid) = keys.Sign(claims);
            }

            if (leftOut is not null)
            {
                LogShortened(logger, account.SamAccountName, client.ClientId, leftOut);
            }

            LogSigned(logger, account.SamAccountName, client.ClientId, kid);
            var proof = proofs.Issue(objectGuid.ToString("D"), client.ClientId, input.Scopes);
            return BrokerResponse.Ok(request.Id, new OidcIdTokenResult(token, kid, expires, proof));
        }
        catch (OidcKeyException ex)
        {
            return Refuse(request, ex.ErrorCode, account, client.ClientId, ex.Message);
        }
    }

    private static bool IsValid(OidcIdTokenRequest input) =>
        OidcAuthorizeRules.IsValidRequest(input.ClientId, input.RedirectUri, input.Scopes, input.IdTokenHint) &&
        input.Nonce is { Length: > 0 and <= OidcIdTokenRequest.MaxNonceLength } nonce && !nonce.Any(char.IsControl) &&
        input.MaxAge is null or (>= 0 and <= MaxMaxAgeSeconds) &&
        input.SignedInWithin is null or (>= 0 and <= MaxMaxAgeSeconds) &&
        (input.AcrValues is null || (input.AcrValues.Count <= OidcIdTokenRequest.MaxAcrValues && input.AcrValues.All(value => value is { Length: > 0 and <= 32 })));

    // True when a member of any group, false when of none, null when one couldn't be read and none said yes: unread is never "no".
    // Userinfo decides the same way.
    internal static async Task<bool?> IsInAnyAsync(
        IAdminDirectory directory, IRecoveryDirectory groupLookup, ILogger logger, DirectoryAccount account, IReadOnlyList<string> groups,
        CancellationToken cancellationToken)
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

                // The membership check also says "no" for a group it can't find (missing, or a name two groups share), which is
                // the app's settings and not this person: only a group that resolves to exactly one group makes it a "no".
                if (await groupLookup.FindGroupSidAsync(group, cancellationToken) is null)
                {
                    LogGroupUnresolved(logger, group, account.SamAccountName);
                    unknown = true;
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

    private BrokerResponse Refuse(BrokerRequest request, string errorCode, DirectoryAccount? account, string client, string reason)
    {
        LogRefused(logger, account?.SamAccountName ?? "someone", client, reason);
        return BrokerResponse.Fail(request.Id, errorCode, $"SHIP didn't sign in to this app: {reason}.");
    }

    [LoggerMessage(EventId = 8420, Level = LogLevel.Information, Message = "Signed an ID token for {Account} to the app {Client}, with the key {KeyId}.")]
    private static partial void LogSigned(ILogger logger, string account, string client, string keyId);

    [LoggerMessage(EventId = 8421, Level = LogLevel.Warning, Message = "No ID token for {Account} to the app {Client}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string client, string reason);

    [LoggerMessage(EventId = 8424, Level = LogLevel.Warning, Message = "The group '{Group}' that an app's sign-in depends on wasn't found (or more than one group has that name), so whether {Account} is in it is unknown.")]
    private static partial void LogGroupUnresolved(ILogger logger, string group, string account);

    [LoggerMessage(EventId = 8422, Level = LogLevel.Warning, Message = "Something about {Account} that an app's sign-in depends on couldn't be read ({Subject}).")]
    internal static partial void LogMembershipUnknown(ILogger logger, Exception exception, string account, string subject);

    [LoggerMessage(EventId = 8428, Level = LogLevel.Warning, Message = "The ID token of {Account} for the app {Client} was too long to come back as id_token_hint, so {LeftOut} left out. Userinfo has everything.")]
    private static partial void LogShortened(ILogger logger, string account, string client, string leftOut);
}
