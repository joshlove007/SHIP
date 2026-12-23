using System.Buffers.Text;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Oidc;
using Ship.Portal.Oidc;
using Ship.Portal.Settings;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>SHIP's OpenID Connect discovery and key set on the portal, and the Settings panel for its signing key.</summary>
public class OidcPortalTests
{
    private const string Issuer = "https://ship.example.test";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private readonly FakeOidcKeyStore _store = new();

    private Task<PortalWithBroker> StartAsync(string? publicUrl = Issuer, string? issuer = Issuer, bool keyStore = true, TimeProvider? time = null)
    {
        var policy = new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup };
        if (issuer is not null)
        {
            policy["OidcClients:Issuer"] = issuer;
        }

        var factory = new PortalFactory(publicUrl is null ? [] : [("Ship:Hosting:PublicUrl", publicUrl)])
        {
            TestServices = time is null ? null : services => services.AddSingleton(time),
        };
        return PortalWithBroker.StartAsync(
            portalTime: time, policy: policy, factory: factory,
            brokerServices: keyStore ? services => services.AddSingleton<IOidcKeyStore>(_store) : null);
    }

    private static HttpClient Client(PortalWithBroker portal) =>
        portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

    [Fact]
    public async Task The_key_set_lists_the_brokers_public_keys_by_thumbprint_for_anyone()
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var response = await client.GetAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);
        var key = Assert.Single(JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!["keys"]!.AsArray())!;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("*", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("public, max-age=60", response.Headers.CacheControl?.ToString());
        Assert.Equal("cross-origin", Assert.Single(response.Headers.GetValues("Cross-Origin-Resource-Policy")));
        Assert.EndsWith("frame-ancestors 'none'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
        Assert.Equal(["RSA", "sig", "RS256"], [key["kty"]!.GetValue<string>(), key["use"]!.GetValue<string>(), key["alg"]!.GetValue<string>()]);
        var canonical = $$"""{"e":"{{key["e"]}}","kty":"RSA","n":"{{key["n"]}}"}""";
        Assert.Equal(Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))), key["kid"]!.GetValue<string>());
        Assert.DoesNotContain("\"d\"", key.ToJsonString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, Issuer, true)]
    [InlineData("https://other.example.test", Issuer, true)]
    [InlineData(Issuer + "/", Issuer, true)]
    [InlineData(Issuer, null, true)]
    [InlineData(Issuer, Issuer, false)]
    public async Task The_provider_answers_404_unless_the_broker_and_public_url_agree_on_the_issuer(string? publicUrl, string? issuer, bool keyStore)
    {
        await using var portal = await StartAsync(publicUrl, issuer, keyStore);
        using var client = Client(portal);

        using var discovery = await client.GetAsync(new Uri(OidcEndpoints.DiscoveryPath, UriKind.Relative), Ct);
        using var jwks = await client.GetAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);
        using var userInfo = await client.GetAsync(new Uri(OidcEndpoints.UserInfoPath, UriKind.Relative), Ct);
        using var picture = await client.GetAsync(new Uri(OidcUserInfoEndpoints.PicturePath, UriKind.Relative), Ct);
        using var signOut = await client.GetAsync(new Uri(OidcEndpoints.EndSessionPath, UriKind.Relative), Ct);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "homeport" });
        using var signOutPost = await client.PostAsync(new Uri(OidcEndpoints.EndSessionPath, UriKind.Relative), form, Ct);

        Assert.All([discovery, jwks, userInfo, picture, signOut, signOutPost], response => Assert.Equal(HttpStatusCode.NotFound, response.StatusCode));
        Assert.Empty(await jwks.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task Without_a_broker_the_key_set_is_unavailable_never_empty()
    {
        using var factory = new PortalFactory(("Ship:Hosting:PublicUrl", Issuer));
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task The_last_key_set_is_served_for_an_hour_while_the_broker_is_away()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time: time);
        using var client = Client(portal);
        var before = await client.GetStringAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);

        portal.DisconnectBroker();
        time.Advance(TimeSpan.FromMinutes(59));
        var during = await client.GetStringAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);
        time.Advance(TimeSpan.FromMinutes(2));
        using var after = await client.GetAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct);

        Assert.Equal(before, during);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, after.StatusCode);
    }

    [Theory]
    [InlineData(OidcEndpoints.UserInfoPath, HttpStatusCode.Unauthorized)]
    [InlineData(OidcEndpoints.EndSessionPath, HttpStatusCode.OK)]
    public async Task Userinfo_and_sign_out_are_never_framed(string path, HttpStatusCode status)
    {
        await using var portal = await StartAsync();
        using var client = Client(portal);

        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), Ct);

        Assert.Equal(status, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.EndsWith("frame-ancestors 'none'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Settings_shows_the_keys_thumbprint_and_offers_the_next_rotation_step()
    {
        await using var portal = await StartAsync();
        using var scope = portal.Factory.Services.CreateScope();
        var panel = scope.ServiceProvider.GetServices<ISettingsPanel>().OfType<OidcSettingsPanel>().Single();
        using var client = Client(portal);
        var kid = JsonNode.Parse(await client.GetStringAsync(new Uri(OidcEndpoints.JwksPath, UriKind.Relative), Ct))!["keys"]![0]!["kid"]!.GetValue<string>();

        var content = await panel.DescribeAsync(new SettingsPanelContext(new ClaimsPrincipal(), new Uri(Issuer)), Ct);

        Assert.Contains(content!.Items!, item => item.Label == "Current key" && item.Value == kid);
        Assert.Contains(content.Items!, item => item.Label == "Discovery" && item.Value == Issuer + OidcEndpoints.DiscoveryPath);
        Assert.Equal("Prepare next key", Assert.Single(content.Actions!).Label);
    }

    [Fact]
    public async Task Settings_shows_no_key_panel_in_direct_ldap_mode()
    {
        await using var portal = await StartAsync(issuer: null, keyStore: false);
        using var scope = portal.Factory.Services.CreateScope();
        var panel = scope.ServiceProvider.GetServices<ISettingsPanel>().OfType<OidcSettingsPanel>().Single();

        Assert.Null(await panel.DescribeAsync(new SettingsPanelContext(new ClaimsPrincipal(), new Uri(Issuer)), Ct));
    }
}
