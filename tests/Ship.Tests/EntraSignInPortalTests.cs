using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core.Entra;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

public sealed class EntraSignInPortalTests : IDisposable
{
    private readonly FakeEntra _entra = new();
    private readonly FakeEntraServer _server;

    public EntraSignInPortalTests() => _server = new FakeEntraServer(_entra);

    public void Dispose() => _server.Dispose();

    private async Task<PortalWithBroker> StartAsync(Dictionary<string, string?>? policy = null, params (string Key, string Value)[] settings)
    {
        var factory = new PortalFactory(settings)
        {
            TestServices = services => services.AddHttpClient(EntraTokenClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _server),
        };
        var portal = await PortalWithBroker.StartAsync(
            policy: policy ?? FakeEntra.Policy(),
            brokerServices: services => services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, TimeProvider.System, NullLogger<EntraMetadata>.Instance)),
            factory: factory);
        _server.Certificate = portal.Factory.Services.GetRequiredService<EntraClientCertificate>().Certificate;
        return portal;
    }

    private static async Task<Uri> StartSignInAsync(HttpClient browser, string query = "?returnUrl=%2Fme")
    {
        using var start = await browser.GetAsync(new Uri(EntraSignInEndpoints.StartPath + query, UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        return start.Headers.Location!;
    }

    private static Dictionary<string, string> Query(Uri uri) =>
        QueryHelpers.ParseQuery(uri.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    private static Task<HttpResponseMessage> CallbackAsync(HttpClient browser, string query) =>
        browser.GetAsync(new Uri(EntraSignInEndpoints.CallbackPath + query, UriKind.Relative), TestContext.Current.CancellationToken);

    [Fact]
    public async Task Signing_in_with_Microsoft_runs_the_code_flow_and_opens_a_session()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        Assert.Contains("Sign in with Microsoft", page, StringComparison.Ordinal);
        Assert.Contains("href=\"/auth/entra/start?returnUrl=%2F\" data-enhance-nav=\"false\"", page, StringComparison.Ordinal);

        var authorize = await StartSignInAsync(browser);
        var request = Query(authorize);
        Assert.Equal($"https://login.microsoftonline.com/{FakeEntra.TenantId}/oauth2/v2.0/authorize", authorize.GetLeftPart(UriPartial.Path));
        Assert.Equal(FakeEntra.ClientId, request["client_id"]);
        Assert.Equal("code", request["response_type"]);
        Assert.Equal("http://localhost/auth/entra/callback", request["redirect_uri"]);
        Assert.Equal("openid profile", request["scope"]);
        Assert.Equal("S256", request["code_challenge_method"]);
        Assert.False(request.ContainsKey("prompt"));

        var code = _server.Authorize(authorize);
        using var callback = await CallbackAsync(browser, $"?code={code}&state={request["state"]}");

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        Assert.Contains("Josh Lovelace", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);
        var redeemed = Assert.Single(_server.TokenRequests);
        Assert.True(redeemed.ProofChecked, redeemed.Problem);
        Assert.False(redeemed.Form.ContainsKey("client_secret"));
    }

    [Fact]
    public async Task A_client_secret_replaces_the_certificate_when_one_is_configured()
    {
        await using var portal = await StartAsync(null, ("Ship:EntraSignIn:ClientSecret", FakeEntraServer.ClientSecret));
        using var browser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        var redeemed = Assert.Single(_server.TokenRequests);
        Assert.True(redeemed.ProofChecked, redeemed.Problem);
        Assert.False(redeemed.Form.ContainsKey("client_assertion"));
    }

    [Fact]
    public async Task Without_Entra_in_the_broker_policy_there_is_no_button_and_no_flow()
    {
        await using var portal = await StartAsync(new Dictionary<string, string?>());
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        using var start = await browser.GetAsync(new Uri(EntraSignInEndpoints.StartPath, UriKind.Relative), ct);

        Assert.DoesNotContain("Sign in with Microsoft", page, StringComparison.Ordinal);
        Assert.Equal("/signin?error=entra_disabled", start.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task A_callback_with_the_wrong_state_or_from_another_browser_is_refused_before_the_code_is_used()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        using var otherBrowser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);
        var code = _server.Authorize(authorize);
        var state = Query(authorize)["state"];

        using var elsewhere = await CallbackAsync(otherBrowser, $"?code={code}&state={state}");
        using var wrongState = await CallbackAsync(browser, $"?code={code}&state=forged");
        using var replayed = await CallbackAsync(browser, $"?code={code}&state={state}");

        Assert.Equal("/signin?error=entra_expired", elsewhere.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=entra_expired&returnUrl=%2Fme", wrongState.Headers.Location?.OriginalString);
        // A callback ends the browser's pending sign-in whatever happens, so the right state can't be tried after a wrong one.
        Assert.Equal("/signin?error=entra_expired", replayed.Headers.Location?.OriginalString);
        Assert.Empty(_server.TokenRequests);
    }

    [Fact]
    public async Task Cancelling_at_Microsoft_returns_to_sign_in_with_a_message()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?error=access_denied&error_description=cancelled&state={Query(authorize)["state"]}");
        var page = await browser.GetStringAsync(new Uri(callback.Headers.Location!.OriginalString, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal("/signin?error=entra_cancelled&returnUrl=%2Fme", callback.Headers.Location?.OriginalString);
        Assert.Contains("Sign in with Microsoft was cancelled.", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_account_the_broker_refuses_gets_the_brokers_reason_and_no_session()
    {
        await using var portal = await StartAsync();
        _server.ChangeClaims = claims => claims["onprem_sid"] = FakeDirectory.Disabled.Sid;
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");
        var page = await browser.GetStringAsync(new Uri("/signin?error=entra_no_account", UriKind.Relative), ct);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Equal("/signin?error=entra_no_account&returnUrl=%2Fme", callback.Headers.Location?.OriginalString);
        Assert.Contains("isn&#x27;t linked to an account that can sign in here", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
    }

    [Theory]
    [InlineData("admin_reauth_required")]
    [InlineData("questions_reauth_required")]
    public async Task Signing_in_again_for_an_action_that_needs_a_recent_sign_in_makes_Microsoft_ask_again(string error)
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri($"/signin?error={error}&returnUrl=%2Fadmin", UriKind.Relative), TestContext.Current.CancellationToken);
        var authorize = await StartSignInAsync(browser, "?returnUrl=%2Fadmin&reauth=1");
        var request = Query(authorize);

        Assert.Contains("href=\"/auth/entra/start?returnUrl=%2Fadmin&amp;reauth=1\" data-enhance-nav=\"false\"", page, StringComparison.Ordinal);
        Assert.Equal("login", request["prompt"]);
        Assert.Equal("0", request["max_age"]);
    }

    [Fact]
    public async Task Only_admins_can_download_the_certificate_to_upload_to_Entra()
    {
        var policy = FakeEntra.Policy();
        policy["Admin:Group"] = FakeDirectory.AdminGroup;
        await using var portal = await StartAsync(policy);
        var ct = TestContext.Current.CancellationToken;
        using var anonymous = portal.CreateBrowser();
        using var admin = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(admin, "josh.lovelace", FakeDirectory.Password)).Dispose();
        using var user = portal.CreateBrowser();
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        (await PortalWithBroker.PostSignInAsync(user, "josh.lovelace", FakeDirectory.Password)).Dispose();

        using var asAnonymous = await anonymous.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        using var asUser = await user.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Add(FakeDirectory.Josh.Sid);
        using var asAdmin = await admin.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Redirect, asAnonymous.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, asUser.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asAdmin.StatusCode);
        Assert.Equal(EntraSignInEndpoints.CertificateFileName, asAdmin.Content.Headers.ContentDisposition?.FileName);
        using var certificate = X509CertificateLoader.LoadCertificate(await asAdmin.Content.ReadAsByteArrayAsync(ct));
        Assert.False(certificate.HasPrivateKey);
        Assert.Equal(_server.Certificate!.Thumbprint, certificate.Thumbprint);
    }

    /// <summary>
    /// Microsoft's authorize and token endpoints, as far as the portal sees them: hands out codes for authorize requests and
    /// redeems them for ID tokens only with the right PKCE verifier, redirect URI and client credential.
    /// </summary>
    private sealed class FakeEntraServer(FakeEntra entra) : HttpMessageHandler
    {
        public const string ClientSecret = "not-a-real-secret";
        private static readonly int[] InvalidGrantCodes = [70008];

        private readonly Dictionary<string, Dictionary<string, string>> _codes = [];

        public X509Certificate2? Certificate { get; set; }

        public Action<Dictionary<string, object>>? ChangeClaims { get; set; }

        public List<(Dictionary<string, string> Form, bool ProofChecked, string? Problem)> TokenRequests { get; } = [];

        /// <summary>What Microsoft does when the person signs in: remembers the request and returns a code.</summary>
        public string Authorize(Uri authorizeUrl)
        {
            var code = "code-" + Guid.NewGuid().ToString("N");
            _codes[code] = QueryHelpers.ParseQuery(authorizeUrl.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
            return code;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal($"https://login.microsoftonline.com/{FakeEntra.TenantId}/oauth2/v2.0/token", request.RequestUri?.ToString());
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken)).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
            var problem = Check(form, request.RequestUri!.ToString());
            TokenRequests.Add((form, problem is null, problem));
            if (problem is not null)
            {
                return Json(HttpStatusCode.BadRequest, new { error = "invalid_grant", error_codes = InvalidGrantCodes });
            }

            var claims = FakeEntra.Claims(DateTimeOffset.UtcNow);
            claims["nonce"] = _codes[form["code"]]["nonce"];
            ChangeClaims?.Invoke(claims);
            return Json(HttpStatusCode.OK, new { token_type = "Bearer", id_token = entra.IdToken(claims) });
        }

        private string? Check(Dictionary<string, string> form, string endpoint)
        {
            if (!_codes.TryGetValue(form.GetValueOrDefault("code") ?? string.Empty, out var authorize))
            {
                return "unknown code";
            }

            if (form.GetValueOrDefault("grant_type") != "authorization_code" || form.GetValueOrDefault("client_id") != FakeEntra.ClientId ||
                form.GetValueOrDefault("redirect_uri") != authorize["redirect_uri"])
            {
                return "grant type, client or redirect URI don't match";
            }

            var verifier = form.GetValueOrDefault("code_verifier") ?? string.Empty;
            if (Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))) != authorize["code_challenge"])
            {
                return "PKCE verifier doesn't match the challenge";
            }

            if (form.TryGetValue("client_secret", out var secret))
            {
                return secret == ClientSecret ? null : "wrong client secret";
            }

            return form.GetValueOrDefault("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" &&
                   form.TryGetValue("client_assertion", out var assertion) && IsValidAssertion(assertion, endpoint)
                ? null
                : "client assertion missing or not signed by the portal's certificate";
        }

        private bool IsValidAssertion(string assertion, string endpoint)
        {
            var parts = assertion.Split('.');
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            var certificate = Certificate!;
            using var key = certificate.GetRSAPublicKey()!;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return header.RootElement.GetProperty("alg").GetString() == "PS256" &&
                   header.RootElement.GetProperty("x5t#S256").GetString() == Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)) &&
                   key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pss) &&
                   payload.RootElement.GetProperty("aud").GetString() == endpoint &&
                   payload.RootElement.GetProperty("iss").GetString() == FakeEntra.ClientId &&
                   payload.RootElement.GetProperty("sub").GetString() == FakeEntra.ClientId &&
                   payload.RootElement.GetProperty("exp").GetInt64() > now;
        }

        private static HttpResponseMessage Json(HttpStatusCode status, object body) => new(status)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, new MediaTypeHeaderValue("application/json")),
        };
    }
}
