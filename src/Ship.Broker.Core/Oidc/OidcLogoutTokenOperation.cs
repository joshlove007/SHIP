using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.SignLogoutToken"/>: a back-channel <c>logout_token</c> (OpenID Connect Back-Channel Logout 1.0
/// §2.4) for a registered app, built here like an ID token: the header is fixed, the issuer is the broker's own setting, the
/// audience is the app, and the claims are only <c>iss</c>, <c>aud</c>, <c>iat</c>, <c>exp</c>, a fresh <c>jti</c>, the
/// back-channel logout event and the <c>sid</c> and/or <c>sub</c> the portal names, never a <c>nonce</c>. The worst a portal
/// that was taken over can do with it is sign someone out of an app.
/// </summary>
public sealed partial class OidcLogoutTokenOperation(
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    OidcKeyRing keys,
    TimeProvider time,
    ILogger<OidcLogoutTokenOperation> logger) : IBrokerOperation
{
    public const string BackchannelEvent = "http://schemas.openid.net/event/backchannel-logout";

    /// <summary>How long a logout token is good for: long enough for a retry or two, well inside HomePort's five minutes.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    public string Name => OidcOperations.SignLogoutToken;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcLogoutTokenRequest>(request, out var input) ||
            (input.ClientId is { } named && (named.Length is 0 or > OidcClient.MaxClientIdLength || named.Any(char.IsControl))) ||
            (input.Sid is null && input.Subject is null) ||
            (input.Sid is not null && !OidcSessionIds.IsValid(input.Sid)) ||
            (input.Subject is not null && (!Guid.TryParseExact(input.Subject, "D", out var subject) || subject == Guid.Empty)) ||
            (input.ClientId is null && (input.Subject is null || input.FramedBy is not { Length: > 0 and <= OidcUris.MaxLength })) ||
            input.SessionApps is { Count: > 50 })
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        var client = input.ClientId is { } clientId ? settings!.Find(clientId) : settings!.Clients.FirstOrDefault(app => app.HomePortal);
        if (client is null)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "This app isn't registered."));
        }

        // The home portal's frame only: never another paired host's, and not when the frame's session signed in to it already.
        if (input.ClientId is null &&
            (OidcHomePort.BaseOf(client) is not { } home || OriginOf(home) is not { } homeOrigin ||
             !string.Equals(homeOrigin, OriginOf(input.FramedBy!), StringComparison.OrdinalIgnoreCase) ||
             input.SessionApps?.Contains(client.ClientId, StringComparer.Ordinal) == true))
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.NoBackchannel, "Not the home portal's frame, or its own session tells it."));
        }

        if (OidcHomePort.BackchannelUri(client) is not { } address)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.NoBackchannel, "This app has no back-channel sign-out address."));
        }

        var now = time.GetUtcNow();
        var claims = new JsonObject
        {
            ["iss"] = settings.Issuer,
            ["aud"] = client.ClientId,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = (now + Lifetime).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["events"] = new JsonObject { [BackchannelEvent] = new JsonObject() },
        };
        if (input.Sid is { } sid)
        {
            claims["sid"] = sid;
        }

        if (input.Subject is { } sub)
        {
            claims["sub"] = sub.ToLowerInvariant();
        }

        try
        {
            var (token, kid) = keys.Sign(claims);
            LogSigned(logger, client.ClientId, address, input.Sid is null ? "all of a person's sessions" : "one session", kid);
            return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcLogoutTokenResult(token, address)));
        }
        catch (OidcKeyException ex)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, ex.ErrorCode, ex.Message));
        }
    }

    private static string? OriginOf(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 ? uri.GetLeftPart(UriPartial.Authority) : null;

    [LoggerMessage(EventId = 8429, Level = LogLevel.Information, Message = "Signed a back-channel sign-out for the app {Client} ({Scope}), to be sent to {Address}, with key {Kid}.")]
    private static partial void LogSigned(ILogger logger, string client, string address, string scope, string kid);
}
