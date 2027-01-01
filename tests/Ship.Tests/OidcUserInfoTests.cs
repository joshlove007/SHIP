using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Oidc;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>Userinfo, the profile picture, sign-out and the claims of a sign-in with SHIP.</summary>
public class OidcUserInfoTests
{
    private const string Issuer = "https://ship.example.test";
    private const string Callback = "https://app.example.test/callback";
    private const string SignedOut = "https://app.example.test/signed-out";
    private const string Secret = "oidc-test-secret-only-not-for-production";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static readonly Guid JordanGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");
    private static readonly Guid OtherGuid = Guid.Parse("0b7c4a52-3d1e-4c55-8f4a-2a9d7e1c6b30");
    private static readonly string Jordan = JordanGuid.ToString("D");
    private static readonly string[] AllScopes = ["openid", "profile", "email", "groups"];

    private readonly FakeDirectory _directory = new();
    private readonly FakeTimeProvider _time = TestBroker.Clock();

    private static Dictionary<string, string?> Policy(string[]? allowed = null, string[]? claimGroups = null)
    {
        var policy = new Dictionary<string, string?> { ["OidcClients:Issuer"] = Issuer, ["Admin:Group"] = FakeDirectory.AdminGroup };
        string[] ids = ["homeport", "rigging"];
        for (var i = 0; i < ids.Length; i++)
        {
            var app = $"OidcClients:Clients:{i}:";
            policy[app + "ClientId"] = ids[i];
            policy[app + "Name"] = ids[i];
            policy[app + "RedirectUris:0"] = Callback;
            policy[app + "PostLogoutRedirectUris:0"] = SignedOut;
            policy[app + "ClientSecretHash"] = OidcClientSecrets.Hash(Secret);
            foreach (var (group, index) in (allowed ?? ["everyone"]).Select((group, index) => (group, index)))
            {
                policy[$"{app}AllowedGroups:{index}"] = group;
            }

            foreach (var (scope, index) in AllScopes.Select((scope, index) => (scope, index)))
            {
                policy[$"{app}AllowedScopes:{index}"] = scope;
            }

            foreach (var (group, index) in (claimGroups ?? ["Visible", "Other"]).Select((group, index) => (group, index)))
            {
                policy[$"{app}GroupClaimFilter:{index}"] = group;
            }
        }

        return policy;
    }

    private static void SetUp(FakeDirectory directory)
    {
        directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        directory.GroupMembers["Visible"] = [FakeDirectory.Jordan.Sid];
        directory.GroupSids["Visible"] = "S-1-5-21-100-200-300-3001";
        directory.GroupSids["Other"] = "S-1-5-21-100-200-300-3002";
        directory.GroupSids[FakeDirectory.AdminGroup] = FakeDirectory.AdminGroupSid;
    }

    private IBrokerRequestHandler Broker(Dictionary<string, string?>? policy = null, Action<IServiceCollection>? more = null)
    {
        SetUp(_directory);
        return TestBroker.Create(_directory, _time, policy: policy ?? Policy(), services: services =>
        {
            services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore());
            more?.Invoke(services);
        });
    }

    private Task<BrokerResponse> SignAsync(IBrokerRequestHandler broker, SessionRequest session, string[]? scopes = null) =>
        broker.SendAsync(_time, OidcOperations.SignIdToken, new OidcIdTokenRequest(session, "homeport", Callback, scopes ?? AllScopes, "nonce"));

    private Task<BrokerResponse> UserInfoAsync(
        IBrokerRequestHandler broker, string? proof, string client = "homeport", string? subject = null, string[]? scopes = null) =>
        broker.SendAsync(_time, OidcUserInfoOperations.UserInfo, new OidcUserInfoRequest(client, subject ?? Jordan, scopes ?? AllScopes, proof));

    // A sign-in that worked, and the proof the broker issued for it.
    private async Task<(IBrokerRequestHandler Broker, SessionRequest Session, string Proof)> SignedAsync(
        Dictionary<string, string?>? policy = null, string[]? scopes = null, Action<IServiceCollection>? more = null)
    {
        var broker = Broker(policy, more);
        var session = await broker.SignInAsync(_time);
        var signed = await SignAsync(broker, session, scopes);
        Assert.True(signed.Success, signed.ErrorMessage);
        return (broker, session, signed.PayloadAs<OidcIdTokenResult>()!.UserInfoProof!);
    }

    private async Task BothAsync(IBrokerRequestHandler broker, SessionRequest session, string proof, string error)
    {
        Assert.Equal(error, (await UserInfoAsync(broker, proof)).ErrorCode);
        Assert.Equal(error, (await SignAsync(broker, session)).ErrorCode);
    }

    private static JsonObject ClaimsOf(string idToken) => JsonNode.Parse(Base64Url.DecodeFromChars(idToken.Split('.')[1]))!.AsObject();

    private static string[] Strings(JsonNode node) => [.. node.AsArray().Select(value => value!.GetValue<string>())];

    [Fact]
    public async Task Userinfo_reads_nothing_without_the_brokers_proof_for_that_person_app_and_scopes()
    {
        var (broker, _, proof) = await SignedAsync(scopes: ["openid", "profile"]);
        _directory.Replace(FakeDirectory.Jordan with { Sid = "S-1-5-21-100-200-300-1200", SamAccountName = "someone.else", ObjectGuid = OtherGuid });
        Assert.True((await UserInfoAsync(broker, proof, scopes: ["openid", "profile"])).Success);
        // Any directory read would now answer temporarily_unavailable instead.
        _directory.FailObjectGuidLookups = true;
        var forged = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

        BrokerResponse[] refused =
        [
            await UserInfoAsync(broker, null, scopes: ["openid", "profile"]),
            await UserInfoAsync(broker, forged, scopes: ["openid", "profile"]),
            await UserInfoAsync(broker, proof, subject: OtherGuid.ToString("D"), scopes: ["openid", "profile"]),
            await UserInfoAsync(broker, proof, client: "rigging", scopes: ["openid", "profile"]),
            await UserInfoAsync(broker, proof, scopes: AllScopes),
            await UserInfoAsync(Broker(), proof, scopes: ["openid", "profile"]),
        ];
        _time.Advance(OidcUserInfoProofs.Lifetime);
        var expired = await UserInfoAsync(broker, proof, scopes: ["openid", "profile"]);

        Assert.All(refused.Append(expired), response => Assert.Equal(OidcErrorCodes.InvalidUserInfoProof, response.ErrorCode));
        Assert.True(OidcUserInfoProofs.Lifetime >= OidcGrants.CodeLifetime + OidcGrants.AccessTokenLifetime);
    }

    [Theory]
    [InlineData("missing", OidcErrorCodes.TemporarilyUnavailable)]
    [InlineData("unreadable", OidcErrorCodes.TemporarilyUnavailable)]
    [InlineData("not-a-member", OidcErrorCodes.AccessDenied)]
    public async Task Userinfo_only_refuses_for_good_when_every_allowed_group_resolved(string trouble, string error)
    {
        _directory.GroupSids["Family"] = "S-1-5-21-100-200-300-2001";
        _directory.GroupSids["Friends"] = "S-1-5-21-100-200-300-2002";
        _directory.GroupMembers["Family"] = [FakeDirectory.Jordan.Sid];
        var (broker, _, proof) = await SignedAsync(Policy(allowed: ["Friends", "Family"]));

        if (trouble == "missing")
        {
            _directory.GroupSids.Remove("Friends");
        }

        // A group that confirms the person settles it, whatever the other one says.
        Assert.True((await UserInfoAsync(broker, proof)).Success);
        _directory.GroupMembers["Family"].Clear();
        _directory.FailGroupLookups = trouble == "unreadable";

        Assert.Equal(error, (await UserInfoAsync(broker, proof)).ErrorCode);
    }

    [Fact]
    public async Task What_cant_be_read_is_never_a_no_nor_a_missing_claim()
    {
        var (broker, session, proof) = await SignedAsync();

        _directory.FailProfileReads = true;
        await BothAsync(broker, session, proof, OidcErrorCodes.TemporarilyUnavailable);
        _directory.FailProfileReads = false;
        _directory.BeforeMembershipCheck = () => throw new InvalidOperationException("The server is not operational.");
        await BothAsync(broker, session, proof, OidcErrorCodes.TemporarilyUnavailable);
        _directory.BeforeMembershipCheck = null;
        _directory.FailObjectGuidLookups = true;
        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, (await UserInfoAsync(broker, proof)).ErrorCode);
        _directory.FailObjectGuidLookups = false;

        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false, StatusUnreadable = true });
        await BothAsync(broker, session, proof, OidcErrorCodes.TemporarilyUnavailable);
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false });
        await BothAsync(broker, session, proof, OidcErrorCodes.AccessDenied);
    }

    [Fact]
    public async Task A_claim_or_role_group_that_cant_be_resolved_fails_the_claims_instead_of_leaving_it_out()
    {
        var (broker, session, proof) = await SignedAsync();

        // Missing, or a name two groups share: the membership check says "no", which isn't known to be true.
        _directory.GroupSids.Remove("Other");
        await BothAsync(broker, session, proof, OidcErrorCodes.TemporarilyUnavailable);
        _directory.GroupSids["Other"] = "S-1-5-21-100-200-300-3002";
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        _directory.GroupSids.Remove(FakeDirectory.AdminGroup);
        await BothAsync(broker, session, proof, OidcErrorCodes.TemporarilyUnavailable);
        _directory.GroupSids[FakeDirectory.AdminGroup] = FakeDirectory.AdminGroupSid;
        var claims = (await UserInfoAsync(broker, proof)).PayloadAs<OidcUserInfoResult>()!.Claims;

        Assert.Empty(claims["ship_roles"]!.AsArray());
        Assert.Equal(["Visible"], Strings(claims["groups"]!));
    }

    [Theory]
    [InlineData("Admin:ConsoleEnabled")]
    [InlineData("Helpdesk:Enabled")]
    public async Task A_role_whose_settings_cant_be_read_fails_the_claims_instead_of_leaving_it_out(string setting)
    {
        var policy = Policy();
        policy[setting] = "not a boolean";
        var broker = Broker(policy);
        var session = await broker.SignInAsync(_time);

        var signed = await SignAsync(broker, session);

        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, signed.ErrorCode);
    }

    private async Task<bool?> RecoveryReadyAsync(IBrokerRequestHandler broker, string proof)
    {
        var response = await UserInfoAsync(broker, proof);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<OidcUserInfoResult>()!.Claims["ship_recovery_ready"]?.GetValue<bool>();
    }

    [Theory]
    [InlineData("SecurityQuestions")]
    [InlineData("Authenticator")]
    public async Task Recovery_readiness_is_left_out_when_a_method_it_needs_cant_be_read(string required)
    {
        var policy = Policy();
        policy["Recovery:Enabled"] = "true";
        policy["Recovery:AllowedOus:0"] = "CN=Users,DC=example,DC=test";
        policy["Recovery:EmailCode"] = "Off";
        policy["Recovery:" + required] = "Required";
        policy["SecurityQuestions:Enabled"] = "true";
        policy["Authenticator:Enabled"] = "true";
        policy["Authenticator:Storage"] = "BrokerFiles";
        var files = new FakeAuthenticatorFiles();
        var (broker, _, proof) = await SignedAsync(policy, more: services => services.AddSingleton<IAuthenticatorStore>(files));

        Assert.False(await RecoveryReadyAsync(broker, proof));

        _directory.Responses[FakeDirectory.Jordan.Sid] = "not an answer set";
        files.Files[FakeDirectory.Jordan.Sid] = "not an authenticator";
        Assert.Null(await RecoveryReadyAsync(broker, proof));

        _directory.Responses.Clear();
        files.Files.Clear();
        _directory.FailResponseReads = true;
        files.FailReads = true;
        Assert.Null(await RecoveryReadyAsync(broker, proof));
    }

    [Fact]
    public async Task The_id_token_carries_the_claims_of_the_granted_scopes_and_no_others()
    {
        var broker = Broker();
        var session = await broker.SignInAsync(_time);

        var bare = ClaimsOf((await SignAsync(broker, session, ["openid"])).PayloadAs<OidcIdTokenResult>()!.IdToken);
        var full = ClaimsOf((await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken);

        Assert.All(["name", "preferred_username", "email", "email_verified", "groups", "ship_roles"], name => Assert.False(bare.ContainsKey(name), name));
        Assert.Equal(("Jordan Langley", "jordan.langley", "jordan.langley@example.test"),
            (full["name"]!.GetValue<string>(), full["preferred_username"]!.GetValue<string>(), full["email"]!.GetValue<string>()));
        Assert.False(full["email_verified"]!.GetValue<bool>());
        Assert.Equal(["Visible"], Strings(full["groups"]!));
        Assert.Equal(["admin"], Strings(full["ship_roles"]!));
        Assert.Equal(Jordan, full["sub"]!.GetValue<string>());
        Assert.False(full.ContainsKey("picture"));
    }

    [Fact]
    public async Task A_group_list_too_long_for_a_hint_is_left_out_of_the_id_token_and_kept_in_userinfo()
    {
        var groups = Enumerable.Range(0, 50).Select(index => $"Group-{index:00}-{new string('x', 120)}").ToArray();
        foreach (var group in groups)
        {
            _directory.GroupMembers[group] = [FakeDirectory.Jordan.Sid];
        }

        var broker = Broker(Policy(claimGroups: groups));
        var session = await broker.SignInAsync(_time);
        var signed = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!;

        var userInfo = (await UserInfoAsync(broker, signed.UserInfoProof)).PayloadAs<OidcUserInfoResult>()!.Claims;

        var token = ClaimsOf(signed.IdToken);
        Assert.Empty(token["groups"]!.AsArray());
        Assert.True(token["_ship_groups_truncated"]!.GetValue<bool>());
        Assert.Equal("Jordan Langley", token["name"]!.GetValue<string>());
        Assert.InRange(signed.IdToken.Length, 1, OidcIdTokenRequest.MaxHintLength - 2048);
        Assert.Equal(groups, Strings(userInfo["groups"]!));
        Assert.False(userInfo.ContainsKey("_ship_groups_truncated"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_id_token_still_too_long_without_groups_leaves_the_profile_to_userinfo_and_still_renews(bool groups)
    {
        string[] scopes = groups ? AllScopes : ["openid", "profile", "email"];
        var broker = Broker();
        var session = await broker.SignInAsync(_time);
        var name = new string('é', 256);
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, DisplayName = name, UserPrincipalName = new string('é', 1000) + "@example.test" });
        var nonce = new string('€', OidcIdTokenRequest.MaxNonceLength);
        Task<BrokerResponse> Sign(string? hint) => broker.SendAsync(_time, OidcOperations.SignIdToken,
            new OidcIdTokenRequest(session, "homeport", Callback, scopes, nonce, IdTokenHint: hint));

        var signed = (await Sign(null)).PayloadAs<OidcIdTokenResult>()!;
        var renewed = await Sign(signed.IdToken);
        var userInfo = (await UserInfoAsync(broker, signed.UserInfoProof, scopes: scopes)).PayloadAs<OidcUserInfoResult>()!.Claims;

        var token = ClaimsOf(signed.IdToken);
        Assert.InRange(signed.IdToken.Length, 1, OidcIdTokenRequest.MaxHintLength - 2048);
        Assert.Equal((nonce, Jordan), (token["nonce"]!.GetValue<string>(), token["sub"]!.GetValue<string>()));
        Assert.All(["name", "upn", "email", "email_verified", "ship_roles"], claim => Assert.False(token.ContainsKey(claim), claim));
        Assert.Equal(groups, token.ContainsKey("_ship_groups_truncated"));
        Assert.True(renewed.Success, renewed.ErrorMessage);
        Assert.Equal(name, userInfo["name"]!.GetValue<string>());
    }

    [Fact]
    public void One_persons_sign_ins_only_push_out_their_own_proofs()
    {
        var proofs = new OidcUserInfoProofs(_time);
        string Issue(string subject) => proofs.Issue(subject, "homeport", ["openid"]);
        bool Allows(string proof, string subject) => proofs.Allows(proof, subject, "homeport", ["openid"]);
        var bystander = Issue("bystander");
        var mine = Enumerable.Range(0, OidcUserInfoProofs.MaxPerSubject).Select(_ => Issue("busy")).ToArray();
        Assert.All(mine, proof => Assert.True(Allows(proof, "busy")));

        var newest = Issue("busy");
        Assert.False(Allows(mine[0], "busy"));
        Assert.True(Allows(mine[1], "busy"));
        for (var i = 0; i < OidcUserInfoProofs.MaxProofs; i++)
        {
            newest = Issue("busy");
        }

        Assert.True(Allows(newest, "busy"));
        Assert.True(Allows(bystander, "bystander"));

        // The table itself is still bounded: enough different people push out the oldest.
        for (var i = 0; i < OidcUserInfoProofs.MaxProofs; i++)
        {
            Issue($"person-{i}");
        }

        Assert.False(Allows(bystander, "bystander"));
    }

    [Fact]
    public void Userinfo_keeps_one_photo_a_person_and_a_bounded_total()
    {
        const int size = 2 * 1024 * 1024;
        var photo = "data:image/png;base64," + Convert.ToBase64String(new byte[size]);
        var cache = new OidcUserInfoCache(_time);
        var expires = _time.GetUtcNow() + OidcGrants.AccessTokenLifetime;
        OidcUserInfoCache.Cached Put(string token, string person, string? picture, int later = 0) =>
            cache.Put(token, expires.AddSeconds(later), new OidcUserInfoResult(new JsonObject { ["sub"] = person }, picture));

        var first = Put("token-1", "jordan", photo);
        var second = Put("token-2", "jordan", photo);

        Assert.Equal(size, cache.PhotoBytes);
        Assert.NotNull(cache.PhotoFor(first));
        Assert.NotNull(cache.PhotoFor(second));

        var others = Enumerable.Range(1, OidcUserInfoCache.MaxPhotoBytes / size)
            .Select(i => Put($"other-{i}", $"person-{i}", photo, later: i)).ToList();

        Assert.Equal(OidcUserInfoCache.MaxPhotoBytes, cache.PhotoBytes);
        Assert.Null(cache.PhotoFor(first));
        Assert.All(others, entry => Assert.NotNull(cache.PhotoFor(entry)));

        _time.Advance(TimeSpan.FromMinutes(10));
        Put("after", "jordan", null);
        Assert.Equal(0, cache.PhotoBytes);
    }

    private async Task<PortalWithBroker> PortalAsync()
    {
        var portal = await PortalWithBroker.StartAsync(portalTime: _time, policy: Policy(),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer)) { TestServices = services => services.AddSingleton<TimeProvider>(_time) },
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()));
        SetUp(portal.Directory);
        portal.Directory.PhotoDataUrl = "data:image/png;base64,aGVsbG8=";
        return portal;
    }

    private static async Task<HttpClient> SignedInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static string Refresh(string page)
    {
        var refresh = Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\" />");
        Assert.True(refresh.Success, page);
        return WebUtility.HtmlDecode(refresh.Groups[1].Value);
    }

    // The whole code flow: what the app gets from /oidc/token.
    private static async Task<JsonNode> TokensAsync(PortalWithBroker portal, HttpClient browser)
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var authorize = QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = "homeport", ["redirect_uri"] = Callback,
            ["scope"] = string.Join(' ', AllScopes), ["state"] = "state", ["nonce"] = "nonce",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
        });
        var page = await browser.GetStringAsync(new Uri(authorize, UriKind.Relative), Ct);
        using var app = portal.Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = QueryHelpers.ParseQuery(new Uri(Refresh(page)).Query)["code"].ToString(),
                ["redirect_uri"] = Callback, ["code_verifier"] = verifier,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{Secret}")));
        using var response = await app.SendAsync(request, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!;
    }

    private static async Task<HttpResponseMessage> BearerAsync(HttpClient client, string? token, string path = OidcEndpoints.UserInfoPath)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.RelativeOrAbsolute));
        request.Headers.Authorization = token is null ? null : new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, Ct);
    }

    [Fact]
    public async Task An_app_reads_userinfo_and_the_picture_with_the_access_token_from_sign_in()
    {
        await using var portal = await PortalAsync();
        using var browser = await SignedInAsync(portal);
        var tokens = await TokensAsync(portal, browser);
        var token = tokens["access_token"]!.GetValue<string>();
        using var app = portal.Factory.CreateClient();

        using var response = await BearerAsync(app, token);
        var claims = JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!;
        var picture = new Uri(claims["picture"]!.GetValue<string>());
        using var image = await app.GetAsync(new Uri(picture.PathAndQuery, UriKind.Relative), Ct);
        using var noCapability = await app.GetAsync(new Uri(OidcUserInfoEndpoints.PicturePath, UriKind.Relative), Ct);
        using var forged = await BearerAsync(app, "not-issued");
        using var anonymous = await BearerAsync(app, null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal("same-origin", Assert.Single(response.Headers.GetValues("Cross-Origin-Resource-Policy")));
        Assert.Equal(Jordan, claims["sub"]!.GetValue<string>());
        Assert.Equal(["Visible"], Strings(claims["groups"]!));
        Assert.False(claims["ship_recovery_ready"]!.GetValue<bool>());
        Assert.False(claims["ship_mfa_enrolled"]!.GetValue<bool>());
        Assert.StartsWith(Issuer + OidcUserInfoEndpoints.PicturePath + "?token=", picture.AbsoluteUri, StringComparison.Ordinal);
        Assert.DoesNotContain(token, picture.AbsoluteUri, StringComparison.Ordinal);
        Assert.Equal("hello", await image.Content.ReadAsStringAsync(Ct));
        Assert.Equal("image/png", image.Content.Headers.ContentType?.MediaType);
        Assert.Equal("cross-origin", Assert.Single(image.Headers.GetValues("Cross-Origin-Resource-Policy")));
        Assert.Equal(HttpStatusCode.NotFound, noCapability.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        // The broker's proof stays between the portal and the broker.
        Assert.Equal(["access_token", "expires_in", "id_token", "scope", "token_type"], tokens.AsObject().Select(pair => pair.Key).Order());
    }

    [Fact]
    public async Task Userinfo_is_cached_for_the_tokens_five_minutes_and_a_grant_without_a_proof_is_invalid()
    {
        await using var portal = await PortalAsync();
        using var browser = await SignedInAsync(portal);
        var token = (await TokensAsync(portal, browser))["access_token"]!.GetValue<string>();
        var grants = portal.Factory.Services.GetRequiredService<OidcGrants>();
        // What a restarted broker, or a portal making up a grant, looks like.
        var unproven = grants.IssueAccessToken(expires => new OidcAccessGrant("homeport", Jordan, ["openid"], expires, new string('a', 43)))!;
        using var app = portal.Factory.CreateClient();

        using var first = await BearerAsync(app, token);
        using var invalid = await BearerAsync(app, unproven);
        portal.DisconnectBroker();
        using var cached = await BearerAsync(app, token);
        _time.Advance(OidcGrants.AccessTokenLifetime);
        using var expired = await BearerAsync(app, token);

        Assert.Equal(HttpStatusCode.Unauthorized, invalid.StatusCode);
        Assert.Contains("invalid_token", invalid.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        Assert.Equal(await first.Content.ReadAsStringAsync(Ct), await cached.Content.ReadAsStringAsync(Ct));
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
    }

    private static string SignOutRequest(string hint) => QueryHelpers.AddQueryString(OidcEndpoints.EndSessionPath, new Dictionary<string, string?>
    {
        ["id_token_hint"] = hint, ["post_logout_redirect_uri"] = SignedOut, ["state"] = "done",
    });

    private static async Task<bool> IsSignedInAsync(HttpClient browser)
    {
        using var response = await browser.GetAsync(new Uri("/me", UriKind.Relative), Ct);
        return response.StatusCode == HttpStatusCode.OK;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_cross_site_sign_out_post_goes_on_as_a_get_that_brings_the_session(bool chunked)
    {
        await using var portal = await PortalAsync();
        using var browser = await SignedInAsync(portal);
        var hint = (await TokensAsync(portal, browser))["id_token"]!.GetValue<string>();
        // The app's cross-site post: SameSite=Lax keeps the session cookie back.
        using var crossSite = portal.Factory.CreateClient();
        var form = new Dictionary<string, string> { ["id_token_hint"] = hint, ["post_logout_redirect_uri"] = SignedOut, ["state"] = "done" };
        using var content = new FormUrlEncodedContent(form);
        using HttpContent body = chunked ? new OidcSignInTests.UnsizedForm(form) : content;

        using var posted = await crossSite.PostAsync(new Uri(OidcEndpoints.EndSessionPath, UriKind.Relative), body, Ct);
        var page = await posted.Content.ReadAsStringAsync(Ct);
        Assert.True(await IsSignedInAsync(browser));
        using var followed = await browser.GetAsync(new Uri(Refresh(page), UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.DoesNotContain("signed out", page, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.Redirect, followed.StatusCode);
        Assert.Equal(SignedOut + "?state=done", followed.Headers.Location?.OriginalString);
        Assert.False(await IsSignedInAsync(browser));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_sign_out_post_over_32_KiB_is_refused_with_or_without_a_length(bool chunked)
    {
        await using var portal = await PortalAsync();
        using var client = portal.Factory.CreateClient();
        var form = new Dictionary<string, string> { ["state"] = new string('a', 33 * 1024) };
        using HttpContent body = chunked ? new OidcSignInTests.UnsizedForm(form) : new FormUrlEncodedContent(form);

        using var response = await client.PostAsync(new Uri(OidcEndpoints.EndSessionPath, UriKind.Relative), body, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task A_sign_out_post_too_long_to_go_on_says_so_and_ends_nothing()
    {
        await using var portal = await PortalAsync();
        using var browser = await SignedInAsync(portal);
        var hint = (await TokensAsync(portal, browser))["id_token"]!.GetValue<string>();
        using var crossSite = portal.Factory.CreateClient();
        // Within the limit on state, but each character is nine in an address.
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["id_token_hint"] = hint, ["state"] = new string('€', 1024) });

        using var response = await crossSite.PostAsync(new Uri(OidcEndpoints.EndSessionPath, UriKind.Relative), form, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("too long", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.True(await IsSignedInAsync(browser));
    }

    [Fact]
    public async Task Sign_out_only_ends_the_session_the_app_means_and_only_says_so_when_it_looked()
    {
        await using var portal = await PortalAsync();
        using var browser = await SignedInAsync(portal);
        var hint = (await TokensAsync(portal, browser))["id_token"]!.GetValue<string>();
        using var stranger = portal.Factory.CreateClient(new() { AllowAutoRedirect = false });

        using var unhinted = await browser.GetAsync(new Uri(OidcEndpoints.EndSessionPath + "?client_id=homeport&post_logout_redirect_uri=" + Uri.EscapeDataString(SignedOut), UriKind.Relative), Ct);
        using var forged = await browser.GetAsync(new Uri(SignOutRequest("a.b.c"), UriKind.Relative), Ct);
        using var elsewhere = await browser.GetAsync(new Uri(SignOutRequest(hint).Replace("signed-out", "other", StringComparison.Ordinal), UriKind.Relative), Ct);
        using var subresource = new HttpRequestMessage(HttpMethod.Get, new Uri(SignOutRequest(hint), UriKind.Relative));
        subresource.Headers.Add("Sec-Fetch-Dest", "image");
        using var notAPage = await browser.SendAsync(subresource, Ct);
        using var nobody = await stranger.GetAsync(new Uri(SignOutRequest(hint), UriKind.Relative), Ct);
        Assert.True(await IsSignedInAsync(browser));

        // Someone else signs in to SHIP in this browser: the hint doesn't name them.
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = OtherGuid });
        using var other = await SignedInAsync(portal);
        using var mismatch = await other.GetAsync(new Uri(SignOutRequest(hint), UriKind.Relative), Ct);

        // Asked, never signed out on a GET without a hint (OidcBackchannelLogoutTests has the Yes).
        Assert.Contains("Sign out of SHIP?", await unhinted.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, elsewhere.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, notAPage.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, nobody.StatusCode);
        // Asked, by name, never signed out on a GET (OidcBackchannelLogoutTests has the Yes).
        Assert.Equal(HttpStatusCode.OK, mismatch.StatusCode);
        Assert.Contains("someone else is signed in", await mismatch.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.True(await IsSignedInAsync(other));
    }
}
