using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Core.Dock;
using System.Text.Json.Nodes;
using Ship.Ldap;
using Ship.Portal.Broker;
using Ship.Portal.Components.Setup;
using Ship.Portal.DirectLdap;
using Ship.Tests.Hosting;

namespace Ship.Tests.Ldap;

/// <summary>The portal in direct LDAP mode: the broker logic in process, over a fake directory server.</summary>
public sealed class DirectLdapPortalTests : IDisposable
{
    private readonly TempDirectory _secrets = new();
    private readonly FakeLdapServer _server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);

    public DirectLdapPortalTests() => File.WriteAllText(PasswordPath, "not-read-by-the-fake-server\n");

    private string PasswordPath => Path.Combine(_secrets.Path, "ship_ldap_bind_password");

    [Fact]
    public async Task The_Dock_manifest_in_direct_LDAP_mode_offers_only_what_a_users_only_console_serves()
    {
        using var factory = Portal(
            ("Ship:Ldap:Server", "dc1.example.test"),
            ("Ship:Ldap:BaseDn", FakeLdapServer.BaseDn),
            ("Ship:Ldap:BindDn", _server.ServiceDn));
        using var client = factory.CreateClient();

        var manifest = JsonNode.Parse(await client.GetStringAsync(new Uri(DockProtocol.ManifestPath, UriKind.Relative), TestContext.Current.CancellationToken))!;

        Assert.Equal(["user"], manifest["manage"]!.AsObject().Select(link => link.Key));
        Assert.Null(manifest["surfaces"]!["admin.group"]);
        Assert.NotNull(manifest["surfaces"]!["admin.user"]);
        Assert.Empty(DockSchema.Validate(manifest.AsObject()));
    }

    [Fact]
    public async Task A_portal_configured_for_direct_LDAP_signs_people_in_without_a_broker()
    {
        using var factory = Portal(
            ("Ship:Ldap:Server", "dc1.example.test"),
            ("Ship:Ldap:BaseDn", FakeLdapServer.BaseDn),
            ("Ship:Ldap:BindDn", _server.ServiceDn));
        using var browser = factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jane.doe", LdapBroker.Password, "/me");
        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        var setup = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/setup", UriKind.Relative), ct));

        Assert.Equal("/me", signIn.Headers.Location?.OriginalString);
        Assert.Contains("Jane Doe", profile, StringComparison.Ordinal);
        Assert.True(factory.Services.GetRequiredService<BrokerHub>().Status.IsDirectLdap);
        Assert.Contains("SHIP connects to the directory directly over LDAP", setup, StringComparison.Ordinal);
        Assert.DoesNotContain("Setup code", setup, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Setup_tests_saves_and_switches_to_direct_LDAP_once()
    {
        using var factory = Portal();
        var setup = factory.Services.GetRequiredService<DirectLdapSetupService>();
        var options = factory.Services.GetRequiredService<DirectLdapOptions>();
        var ct = TestContext.Current.CancellationToken;
        var enrollment = factory.Services.GetRequiredService<EnrollmentService>();
        var pairing = enrollment.Create(new Uri("wss://192.0.2.10:8443/broker/channel"));

        var missingGroup = await setup.UseAsync(_server.Settings, "No Such Group", "192.0.2.1", Unlocked(factory), ct);
        var used = await setup.UseAsync(_server.Settings, LdapBroker.AdminGroup, "192.0.2.1", Unlocked(factory), ct);
        var again = await setup.UseAsync(_server.Settings, null, "192.0.2.1", Unlocked(factory), ct);

        Assert.Contains("wasn't found", missingGroup.Problem, StringComparison.Ordinal);
        Assert.True(used.Succeeded, used.Problem);
        Assert.Equal("Setup is closed.", again.Problem);
        // A pairing command made before choosing direct LDAP no longer pairs a broker, and no new one can be made.
        Assert.False(enrollment.TryEnroll(pairing.Code, new string('a', 64)));
        Assert.Throws<InvalidOperationException>(() => enrollment.Create(new Uri("wss://192.0.2.10:8443/broker/channel")));
        Assert.False(factory.Services.GetRequiredService<SetupCodeService>().IsSetupOpen);
        Assert.True(factory.Services.GetRequiredService<BrokerHub>().Status.IsDirectLdap);
        Assert.DoesNotContain("not-read-by-the-fake-server", File.ReadAllText(Path.Combine(options.DataPath, LdapModeStore.FileName)), StringComparison.Ordinal);
        Assert.Contains(LdapBroker.AdminGroup, File.ReadAllText(Path.Combine(options.DataPath, "policy.json")), StringComparison.Ordinal);

        // The admin group from setup opens the console and Settings to its members.
        var hub = factory.Services.GetRequiredService<BrokerHub>();
        var signIn = await hub.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", LdapBroker.Password, Broker.TestBroker.PortalSession), ct);
        var capabilities = await hub.SendAsync(AdminOperations.Capabilities, new SessionRequest(signIn.PayloadAs<SignInResult>()!.Ticket, Broker.TestBroker.PortalSession), ct);
        Assert.True(capabilities.PayloadAs<AdminCapabilities>()!.IsAdmin);

        // The Activity page reads SHIP's own log file here: the sign-in just made is in it.
        var activity = await hub.SendAsync(AdminHistoryOperations.Activity,
            new AdminActivityRequest(new SessionRequest(signIn.PayloadAs<SignInResult>()!.Ticket, Broker.TestBroker.PortalSession)), ct);
        Assert.Contains(activity.PayloadAs<AdminActivityPage>()!.Events, item => item.Actor == "jordan.langley" && item.Feature == "signin");
        Assert.True(File.Exists(Path.Combine(options.DataPath, "activity", "activity.jsonl")));

        setup.Stop("jordan.langley");
        Assert.True(factory.Services.GetRequiredService<SetupCodeService>().IsSetupOpen);
        Assert.False(factory.Services.GetRequiredService<SetupCodeService>().CodeShownInWebsite);
        Assert.False(enrollment.TryEnroll(pairing.Code, new string('a', 64)));
        Assert.NotNull(enrollment.Create(new Uri("wss://192.0.2.10:8443/broker/channel")));
        Assert.False(factory.Services.GetRequiredService<BrokerHub>().Status.IsConnected);
        Assert.False(File.Exists(Path.Combine(options.DataPath, LdapModeStore.FileName)));
    }

    [Fact]
    public async Task A_setup_code_shown_on_the_website_never_sends_the_password_anywhere()
    {
        using var factory = Portal();
        var setup = factory.Services.GetRequiredService<DirectLdapSetupService>();
        var codes = factory.Services.GetRequiredService<SetupCodeService>();
        var ct = TestContext.Current.CancellationToken;

        // An admin unpaired a broker and was shown the new code.
        _ = codes.Reopen();
        var test = await setup.TestAsync(_server.Settings, null, Unlocked(factory), ct);
        var use = await setup.UseAsync(_server.Settings, null, "192.0.2.1", Unlocked(factory), ct);
        var boundWhileRefused = _server.BoundAs.Count;
        var shownPage = Unlocked(factory);
        codes.ReopenInLogOnly();
        // A page still unlocked with the code that was shown can't use the new one.
        var stalePage = await setup.UseAsync(_server.Settings, null, "192.0.2.1", shownPage, ct);
        var fromTheLog = await setup.UseAsync(_server.Settings, null, "192.0.2.1", Unlocked(factory), ct);

        Assert.Contains("shown on the website", test.Problem, StringComparison.Ordinal);
        Assert.Contains("shown on the website", use.Problem, StringComparison.Ordinal);
        Assert.Equal(0, boundWhileRefused);
        Assert.Contains("setup code has changed", stalePage.Problem, StringComparison.Ordinal);
        Assert.True(fromTheLog.Succeeded, fromTheLog.Problem);
    }

    [Fact]
    public async Task The_setup_form_says_what_direct_LDAP_costs_and_where_the_password_comes_from()
    {
        using var factory = Portal();
        await using var scope = factory.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost/setup");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());

        var html = WebUtility.HtmlDecode(await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<DirectLdapSetupForm>(ParameterView.FromDictionary(new Dictionary<string, object?> { ["Client"] = "test" }))).ToHtmlString()));

        Assert.Contains("this container holds a directory password", html, StringComparison.Ordinal);
        Assert.Contains("never Domain Admins", html, StringComparison.Ordinal);
        Assert.Contains(PasswordPath, html, StringComparison.Ordinal);
        Assert.Contains("The file is there.", html, StringComparison.Ordinal);
        Assert.Contains(DirectLdapSetupForm.DocsUrl, html, StringComparison.Ordinal);
        Assert.DoesNotContain("type=\"password\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_settings_key_checks_say_the_keys_are_in_the_portals_key_folder()
    {
        var pepper = new Ship.Broker.Core.Questions.AnswerPepperAction(new AnswerPepperKeyFile(_secrets.Path));
        var authenticator = new Ship.Broker.Core.Authenticator.AuthenticatorKeyAction(new AuthenticatorKeyFile(_secrets.Path));

        foreach (var description in new[] { pepper.Info.Description, authenticator.Info.Description })
        {
            Assert.Contains("in the portal's key folder", description, StringComparison.Ordinal);
            Assert.DoesNotContain("domain controller", description, StringComparison.Ordinal);
        }

        var result = await pepper.RunAsync(null!, null, TestContext.Current.CancellationToken);
        Assert.DoesNotContain("domain controller", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_error_in_the_in_process_broker_is_a_generic_answer_not_a_crash()
    {
        var hub = new BrokerHub(TimeProvider.System, NullLogger<BrokerHub>.Instance);
        hub.AttachLocal(new ThrowingHandler(), new BrokerHello(ChannelProtocol.Version, "test", "dc1", "example.test"));

        var response = await hub.SendAsync(BrokerOperations.Ping, null, TestContext.Current.CancellationToken);
        hub.DetachLocal();

        Assert.Equal(BrokerErrorCodes.BrokerError, response.ErrorCode);
        Assert.DoesNotContain("boom", response.ErrorMessage, StringComparison.Ordinal);
        await Assert.ThrowsAsync<BrokerUnavailableException>(() => hub.SendAsync(BrokerOperations.Ping, null, TestContext.Current.CancellationToken));
    }

    public void Dispose() => _secrets.Dispose();

    // As if the page had just been unlocked with the current setup code.
    private static long Unlocked(PortalFactory factory) => factory.Services.GetRequiredService<SetupCodeService>().CurrentGeneration;

    private PortalFactory Portal(params (string Key, string Value)[] settings) => new(settings)
    {
        TestServices = services =>
        {
            var original = (DirectLdapOptions)services.Last(service => service.ServiceType == typeof(DirectLdapOptions)).ImplementationInstance!;
            services.AddSingleton(original with { PasswordFile = new BindPasswordFile(PasswordPath), Connector = (_, _) => _server });
        },
    };

    private sealed class ThrowingHandler : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("boom");
    }
}
