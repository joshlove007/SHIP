using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Authenticator;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;
using Ship.WebAuthn;

namespace Ship.Tests.Passkeys;

/// <summary>The passkey card on the portal's own My profile page.</summary>
public sealed class PasskeyPortalTests
{
    [Fact]
    public async Task My_profile_in_SHIPs_own_window_offers_adding_a_passkey()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>
        {
            ["Passkeys:Enabled"] = "true",
            ["Passkeys:SiteAddress"] = "https://id.example.com",
        });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.NewGuid() });
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");

        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Contains("Add a passkey", profile, StringComparison.Ordinal);
        Assert.DoesNotContain("Open in SHIP", profile, StringComparison.Ordinal);
    }
}

/// <summary>"Use a passkey" on the sign-in code page, through the portal's own endpoints.</summary>
public sealed class PasskeySignInPortalTests
{
    private const string Origin = "https://id.example.com";

    private readonly FakeAuthenticatorFiles _files = new();
    private readonly FixedAuthenticatorKey _key = new(9);
    private readonly InMemoryPasskeyStore _store = new();

    [Fact]
    public async Task The_code_page_offers_a_passkey_and_its_answer_finishes_the_sign_in()
    {
        var ct = TestContext.Current.CancellationToken;
        var user = Guid.NewGuid();
        var secret = Authenticators.NewSecret();
        var sid = FakeDirectory.Jordan.Sid;
        _files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, _key.Value.Span);
        var site = PasskeySite.TryParse(Origin)!;
        var registration = PasskeyRegistration.Begin(site, "SHIP", user, "jordan.langley", "Jordan", []);
        using var credential = Register(registration.OptionsJson);
        var stored = await PasskeyRegistration.CompleteAsync(site, "SHIP", registration, credential.Answer, "Phone", DateTimeOffset.UtcNow, (_, _) => Task.FromResult(false), ct);
        await _store.WriteAsync(user, [stored with { AddedWithSecondFactor = true }], ct);

        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?>
            {
                ["Authenticator:Enabled"] = "true",
                ["Passkeys:Enabled"] = "true",
                ["Passkeys:SiteAddress"] = Origin,
            },
            brokerServices: services =>
            {
                services.AddSingleton<IAuthenticatorStore>(_files);
                services.AddSingleton<IAuthenticatorKey>(_key);
                services.AddSingleton<IPasskeyStore>(_store);
            });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = user });
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        Assert.Equal("/signin/code", signIn.Headers.Location?.OriginalString);

        var page = await browser.GetStringAsync(new Uri("/signin/code", UriKind.Relative), ct);
        Assert.Contains("Use a passkey", page, StringComparison.Ordinal);
        Assert.Contains("data-passkey-signin", page, StringComparison.Ordinal);
        var token = PortalWithBroker.AntiforgeryToken(page);

        using var optionsForm = new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token });
        using var optionsReply = await browser.PostAsync(new Uri("/auth/signin/passkey/options", UriKind.Relative), optionsForm, ct);
        using var options = System.Text.Json.JsonDocument.Parse(await optionsReply.Content.ReadAsStringAsync(ct));
        var optionsJson = options.RootElement.GetProperty("options").GetString()!;

        using var answerForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["response"] = credential.Credential.Assert(optionsJson, Origin),
        });
        using var done = await browser.PostAsync(new Uri("/auth/signin/passkey", UriKind.Relative), answerForm, ct);

        Assert.Equal("/me", done.Headers.Location?.OriginalString);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Equal(System.Net.HttpStatusCode.OK, profile.StatusCode);
    }

    private sealed record Registered(string Answer, SoftwareCredential Credential) : IDisposable
    {
        public void Dispose() => Credential.Dispose();
    }

    private static Registered Register(string optionsJson)
    {
        var answer = SoftwareAuthenticator.Register(optionsJson, Origin, out var credential, backupEligible: true);
        return new Registered(answer, credential);
    }
}
