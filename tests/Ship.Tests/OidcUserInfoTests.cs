using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Oidc;
using Ship.Tests.Broker;
namespace Ship.Tests.Broker
{
    internal sealed partial class FakeDirectory
    {
        public Task<DirectoryAccount?> FindByObjectGuidAsync(Guid id, CancellationToken cancellationToken) =>
            Task.FromResult(SignInAccounts().SingleOrDefault(account => account.ObjectGuid == id));
    }
}
namespace Ship.Tests.Hosting
{
public class OidcUserInfoTests
{
    private const string Issuer = "https://ship.example.test";
    private const string Callback = "https://app.example.test/callback";
    private const string Logout = "https://app.example.test/logout";
    private const string Secret = "oidc-test-secret-only-not-for-production";
    private static readonly Guid Subject = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");
    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static Dictionary<string, string?> Policy(bool verified = false) => new()
    {
        ["OidcClients:Issuer"] = Issuer,
        ["OidcClients:EmailVerified"] = verified ? "true" : "false",
        ["OidcClients:Clients:0:ClientId"] = "homeport",
        ["OidcClients:Clients:0:Name"] = "HomePort",
        ["OidcClients:Clients:0:RedirectUris:0"] = Callback,
        ["OidcClients:Clients:0:PostLogoutRedirectUris:0"] = Logout,
        ["OidcClients:Clients:0:AllowedGroups:0"] = "everyone",
        ["OidcClients:Clients:0:AllowedScopes:0"] = "openid",
        ["OidcClients:Clients:0:AllowedScopes:1"] = "profile",
        ["OidcClients:Clients:0:AllowedScopes:2"] = "email",
        ["OidcClients:Clients:0:AllowedScopes:3"] = "groups",
        ["OidcClients:Clients:0:GroupClaimFilter:0"] = "Visible",
        ["OidcClients:Clients:0:GroupClaimFilter:1"] = "Hidden",
        ["OidcClients:Clients:0:ClientSecretHash"] = OidcClientSecrets.Hash(Secret),
        ["Admin:Group"] = FakeDirectory.AdminGroup,
    };
    private static async Task<PortalWithBroker> StartAsync(bool verified = false, FakeTimeProvider? time = null, string[]? allowedGroups = null)
    {
        var policy = Policy(verified);
        if (allowedGroups is not null)
        {
            policy.Remove("OidcClients:Clients:0:AllowedGroups:0");
            for (var i = 0; i < allowedGroups.Length; i++) policy[$"OidcClients:Clients:0:AllowedGroups:{i}"] = allowedGroups[i];
        }
        var portal = await PortalWithBroker.StartAsync(portalTime: time, policy: policy,
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer))
            {
                TestServices = services =>
                {
                    if (time is not null) services.AddSingleton<TimeProvider>(time);
                    services.AddShipOidcUserInfo();
                },
            },
            brokerServices: services =>
            {
                services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore());
                services.AddOidcUserInfoOperations();
            });
        portal.Directory.Replace(FakeDirectory.Josh with { ObjectGuid = Subject });
        portal.Directory.GroupMembers["Visible"] = [FakeDirectory.Josh.Sid];
        portal.Directory.PhotoDataUrl = "data:image/png;base64,aGVsbG8=";
        return portal;
    }
    private static DefaultHttpContext Context(PortalWithBroker portal, string? token = null)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = portal.Factory.Services,
            RequestAborted = Ct,
        };
        context.Response.Body = new MemoryStream();
        if (token is not null) context.Request.Headers.Authorization = "Bearer " + token;
        return context;
    }
    private static async Task<(int Status, JsonNode? Body)> AnswerAsync(DefaultHttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body);
        var body = await reader.ReadToEndAsync(Ct);
        return (context.Response.StatusCode, body.Length == 0 ? null : JsonNode.Parse(body));
    }
    private static async Task<(int Status, JsonNode? Body)> UserInfoAsync(DefaultHttpContext context) =>
        await AnswerAsync(context, await OidcUserInfoEndpoints.UserInfoAsync(context, context.RequestServices.GetRequiredService<OidcIssuer>(),
            context.RequestServices.GetRequiredService<OidcGrants>(), context.RequestServices.GetRequiredService<OidcUserInfoCache>(),
            context.RequestServices.GetRequiredService<BrokerClient>()));
    [Fact]
    public async Task The_real_six_grant_produces_scoped_claims_and_a_picture_capability()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var authorize = QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = "homeport", ["redirect_uri"] = Callback,
            ["scope"] = "openid profile email groups", ["state"] = "state", ["nonce"] = "nonce",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
        });
        using var auth = await browser.GetAsync(new Uri(authorize, UriKind.Relative), Ct);
        var page = await auth.Content.ReadAsStringAsync(Ct);
        var encoded = Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\" />").Groups[1].Value;
        var code = QueryHelpers.ParseQuery(new Uri(WebUtility.HtmlDecode(encoded)).Query)["code"].ToString();
        using var app = portal.Factory.CreateClient();
        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Callback, ["code_verifier"] = verifier,
            }),
        };
        tokenRequest.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{Secret}")));
        using var tokenResponse = await app.SendAsync(tokenRequest, Ct);
        Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);
        var token = JsonNode.Parse(await tokenResponse.Content.ReadAsStringAsync(Ct))!["access_token"]!.GetValue<string>();

        var context = Context(portal, token);
        var (status, claims) = await UserInfoAsync(context);
        Assert.Equal(200, status);
        Assert.Equal(Subject.ToString("D"), claims!["sub"]!.GetValue<string>());
        Assert.Equal("Josh Lovelace", claims["name"]!.GetValue<string>());
        Assert.Equal("josh.lovelace", claims["preferred_username"]!.GetValue<string>());
        Assert.Equal("josh.lovelace@example.test", claims["upn"]!.GetValue<string>());
        Assert.Equal("josh.lovelace@example.test", claims["email"]!.GetValue<string>());
        Assert.False(claims["email_verified"]!.GetValue<bool>());
        Assert.Equal(["Visible"], claims["groups"]!.AsArray().Select(group => group!.GetValue<string>()));
        Assert.Equal(["admin"], claims["ship_roles"]!.AsArray().Select(role => role!.GetValue<string>()));
        Assert.False(claims["ship_recovery_ready"]!.GetValue<bool>());
        Assert.False(claims["ship_mfa_enrolled"]!.GetValue<bool>());
        Assert.Equal("no-store", context.Response.Headers.CacheControl.ToString());
        var picture = claims["picture"]!.GetValue<string>();
        Assert.StartsWith(Issuer + OidcUserInfoEndpoints.PicturePath + "?token=", picture, StringComparison.Ordinal);
        Assert.DoesNotContain(token, picture, StringComparison.Ordinal);
        var pictureContext = Context(portal);
        pictureContext.Request.QueryString = new QueryString(new Uri(picture).Query);
        var pictureResult = await OidcUserInfoEndpoints.PictureAsync(pictureContext, portal.Factory.Services.GetRequiredService<OidcIssuer>(),
            portal.Factory.Services.GetRequiredService<OidcGrants>(), portal.Factory.Services.GetRequiredService<OidcUserInfoCache>());
        await pictureResult.ExecuteAsync(pictureContext);
        Assert.Equal("image/png", pictureContext.Response.ContentType);
        pictureContext.Response.Body.Position = 0;
        using var reader = new StreamReader(pictureContext.Response.Body);
        Assert.Equal("hello", await reader.ReadToEndAsync(Ct));
    }
    [Fact]
    public async Task Cache_is_five_minutes_per_token_and_never_caches_a_failure()
    {
        var time = TestBroker.Clock();
        await using var portal = await StartAsync(time: time);
        var grants = portal.Factory.Services.GetRequiredService<OidcGrants>();
        var token = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid", "profile"], expires))!;
        var other = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid"], expires))!;
        var (status, first) = await UserInfoAsync(Context(portal, token));
        Assert.Equal(200, status);
        portal.Directory.PhotoDataUrl = null;
        var (_, cached) = await UserInfoAsync(Context(portal, token));
        Assert.Equal(first!["picture"]!.GetValue<string>(), cached!["picture"]!.GetValue<string>());
        var (_, separate) = await UserInfoAsync(Context(portal, other));
        Assert.Equal(["sub"], separate!.AsObject().Select(pair => pair.Key));
        portal.DisconnectBroker();
        var (_, stillCached) = await UserInfoAsync(Context(portal, token));
        Assert.NotNull(stillCached);
        time.Advance(TimeSpan.FromMinutes(5));
        var (expired, _) = await UserInfoAsync(Context(portal, token));
        Assert.Equal(401, expired);
        Assert.Equal(401, (await UserInfoAsync(Context(portal, "not-issued"))).Status);
        Assert.Equal(401, (await UserInfoAsync(Context(portal))).Status);
    }
    [Fact]
    public async Task Email_is_verified_only_by_opt_in_and_group_failure_fails_closed()
    {
        await using var portal = await StartAsync(verified: true);
        var grants = portal.Factory.Services.GetRequiredService<OidcGrants>();
        var token = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid", "email", "groups"], expires))!;
        portal.Directory.GroupMembers["Hidden"] = [FakeDirectory.Josh.Sid];
        var (_, claims) = await UserInfoAsync(Context(portal, token));
        Assert.True(claims!["email_verified"]!.GetValue<bool>());
        Assert.Equal(["Visible", "Hidden"], claims["groups"]!.AsArray().Select(group => group!.GetValue<string>()));
        var failed = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid", "groups"], expires))!;
        portal.Directory.BeforeMembershipCheck = () => Task.FromException(new InvalidOperationException("directory unavailable"));
        var (_, cut) = await UserInfoAsync(Context(portal, failed));
        Assert.Empty(cut!["groups"]!.AsArray());
        Assert.True(cut["_ship_groups_truncated"]!.GetValue<bool>());
    }
    [Theory]
    [InlineData("missing", null, OidcErrorCodes.TemporarilyUnavailable, 503)]
    [InlineData("ambiguous", null, OidcErrorCodes.TemporarilyUnavailable, 503)]
    [InlineData("lookup-fails", null, OidcErrorCodes.TemporarilyUnavailable, 503)]
    [InlineData("resolved-nonmember", "S-1-5-21-100-200-300-9999", OidcErrorCodes.AccessDenied, 401)]
    public async Task Userinfo_only_denies_an_allowed_group_when_its_name_resolves(string scenario, string? sid, string error, int status)
    {
        await using var portal = await StartAsync(allowedGroups: ["Denied", "Other"]);
        portal.Directory.GroupSids["Other"] = "S-1-5-21-100-200-300-9998";
        if (sid is not null) portal.Directory.GroupSids["Denied"] = sid;
        if (scenario == "lookup-fails") portal.Directory.FailNextGroupLookups = 1;
        var grants = portal.Factory.Services.GetRequiredService<OidcGrants>();
        var token = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid"], expires))!;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        var result = await broker.CallAsync<OidcUserInfoResult>(OidcUserInfoOperations.UserInfo,
            new OidcUserInfoRequest("homeport", Subject.ToString("D"), ["openid"]), Ct);
        Assert.Equal(error, result.ErrorCode);
        if (scenario == "lookup-fails") portal.Directory.FailNextGroupLookups = 1;
        var (http, body) = await UserInfoAsync(Context(portal, token));
        Assert.Equal(status, http);
        Assert.Equal(status == 503 ? "temporarily_unavailable" : "invalid_token", body!["error"]!.GetValue<string>());
    }
    [Fact]
    public async Task One_confirmed_allowed_group_wins_even_after_an_unresolved_group()
    {
        await using var portal = await StartAsync(allowedGroups: ["Missing", "Member"]);
        portal.Directory.GroupMembers["Member"] = [FakeDirectory.Josh.Sid];
        var grants = portal.Factory.Services.GetRequiredService<OidcGrants>();
        var token = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Subject.ToString("D"), ["openid"], expires))!;
        var (status, claims) = await UserInfoAsync(Context(portal, token));
        Assert.Equal(200, status);
        Assert.Equal(Subject.ToString("D"), claims!["sub"]!.GetValue<string>());
        Assert.Equal(1, portal.Directory.GroupLookups);
    }
    [Fact]
    public async Task Logout_verifies_a_hint_and_an_exact_registered_uri_before_signing_out()
    {
        await using var portal = await StartAsync();
        var keys = new FakeOidcKeyStore();
        var time = TestBroker.Clock();
        var directory = portal.Directory;
        OidcUserInfoOperation? claimsOp = null;
        var broker = TestBroker.Create(directory, time, policy: Policy(), services: services =>
        {
            services.AddSingleton<IOidcKeyStore>(keys);
            services.AddOidcUserInfoOperations();
        }, built: provider => claimsOp = provider.GetServices<Ship.Broker.Core.Operations.IBrokerOperation>().OfType<OidcUserInfoOperation>().Single());
        var session = await broker.SignInAsync(time);
        var signed = await broker.SendAsync(time, OidcOperations.SignIdToken,
            new OidcIdTokenRequest(session, "homeport", Callback, ["openid"], "nonce"));
        var hint = signed.PayloadAs<OidcIdTokenResult>()!.IdToken;
        var claims = new JsonObject();
        var request = new BrokerRequest(Guid.NewGuid(), OidcOperations.SignIdToken, time.GetUtcNow(), time.GetUtcNow().AddMinutes(1));
        Assert.True(await claimsOp!.AddToTokenAsync(request, claims, "homeport", Subject.ToString("D"), ["openid", "email"], Ct));
        Assert.False(claims["email_verified"]!.GetValue<bool>());
        var exact = await broker.SendAsync(time, OidcUserInfoOperations.Logout, new OidcLogoutRequest(null, hint, Logout));
        Assert.True(exact.Success);
        Assert.Equal(Subject.ToString("D"), exact.PayloadAs<OidcLogoutResult>()!.Subject);
        var bad = await broker.SendAsync(time, OidcUserInfoOperations.Logout, new OidcLogoutRequest("homeport", hint, Logout + "/"));
        Assert.Equal(OidcErrorCodes.InvalidRedirectUri, bad.ErrorCode);
        var forged = await broker.SendAsync(time, OidcUserInfoOperations.Logout, new OidcLogoutRequest("homeport", "a.b.c", Logout));
        Assert.Equal(OidcErrorCodes.InvalidHint, forged.ErrorCode);
        var noHint = await broker.SendAsync(time, OidcUserInfoOperations.Logout, new OidcLogoutRequest("homeport", null, Logout));
        Assert.True(noHint.Success);
            var context = Context(portal);
            context.Request.QueryString = new QueryString("?client_id=homeport&post_logout_redirect_uri=" + Uri.EscapeDataString(Logout) + "&state=done");
            var response = await OidcUserInfoEndpoints.LogoutAsync(context, portal.Factory.Services.GetRequiredService<OidcIssuer>(),
                portal.Factory.Services.GetRequiredService<BrokerClient>(), portal.Factory.Services.GetRequiredService<SessionActivity>());
            await response.ExecuteAsync(context);
            Assert.Equal(302, context.Response.StatusCode);
            Assert.Equal(Logout + "?state=done", context.Response.Headers.Location.ToString());
    }
    }
}
