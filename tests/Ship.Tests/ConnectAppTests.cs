using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Apps;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>"Connect an app": the read-only bind account, the generated password and what an LDAP app is told to type in.</summary>
public class ConnectAppTests
{
    private const string AdminSession = "portal-session-connect-app-0123";

    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Theory]
    [InlineData("Jellyfin", "app-jellyfin")]
    [InlineData("  Next Cloud  ", "app-next-cloud")]
    [InlineData("my.gitea_server", "app-my-gitea-server")]
    [InlineData("A very long application name indeed", "app-a-very-long-appl")]
    [InlineData("Ünï", "app-n")]
    public void An_app_name_becomes_a_short_account_name_the_directory_accepts(string name, string expected)
    {
        var account = AppConnector.AccountName(name);

        Assert.Equal(expected, account);
        Assert.True(account!.Length <= 20);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("---")]
    [InlineData("日本")]
    public void A_name_with_nothing_usable_in_it_is_refused(string? name)
    {
        Assert.Null(AppConnector.AccountName(name));
        Assert.NotNull(AppConnector.NameProblem(name));
    }

    [Fact]
    public void A_name_with_control_characters_or_too_long_is_refused()
    {
        Assert.NotNull(AppConnector.NameProblem("Jelly\nfin"));
        Assert.NotNull(AppConnector.NameProblem(new string('a', AppConnector.MaxAppNameLength + 1)));
        Assert.Null(AppConnector.NameProblem("Jellyfin"));
    }

    [Fact]
    public void Generated_passwords_are_long_random_and_have_every_kind_of_character()
    {
        var passwords = Enumerable.Range(0, 50).Select(_ => AppConnector.GeneratePassword()).ToList();

        Assert.Equal(passwords.Count, passwords.Distinct().Count());
        Assert.All(passwords, password =>
        {
            Assert.Equal(32, password.Length);
            Assert.Contains(password, char.IsLower);
            Assert.Contains(password, char.IsUpper);
            Assert.Contains(password, char.IsDigit);
            Assert.Contains(password, c => "-_.+=".Contains(c, StringComparison.Ordinal));
            Assert.DoesNotContain(password, c => "\"'\\%&<>`$ ".Contains(c, StringComparison.Ordinal));
        });
    }

    [Fact]
    public void The_new_account_never_prints_its_password()
    {
        var summary = new AdminObjectSummary(Guid.NewGuid(), AdminObjectKind.User, "App: Jellyfin", "CN=App: Jellyfin,OU=SHIP Apps,DC=example,DC=test", "example.test/SHIP Apps", "app-jellyfin");
        var app = new ConnectedApp("Jellyfin", summary, "DC=example,DC=test", "S3cret-Pass-word", []);

        Assert.DoesNotContain("S3cret", app.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("S3cret", ConnectOutcome.Failed("x", "y", []).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Apps_are_told_the_server_the_base_DN_the_bind_DN_and_filters_that_fit_the_directory()
    {
        var settings = LdapAppSettings.For("DC1", "example.test", "DC=example,DC=test", "CN=App: Jellyfin,OU=SHIP Apps,DC=example,DC=test");
        var general = settings.General().ToDictionary(setting => setting.Label, setting => setting.Value);

        Assert.Equal("dc1.example.test", settings.Host);
        Assert.Equal("ldaps://dc1.example.test:636", settings.Url);
        Assert.Equal("636", general["Port"]);
        Assert.Equal("DC=example,DC=test", general["Base DN"]);
        Assert.Equal("CN=App: Jellyfin,OU=SHIP Apps,DC=example,DC=test", general["Bind DN (the account to sign in as)"]);
        Assert.Contains("userAccountControl:1.2.840.113556.1.4.803:=2", general["User filter"], StringComparison.Ordinal);
        Assert.Equal("(objectClass=group)", general["Group filter"]);
        Assert.Equal(["Jellyfin", "Nextcloud", "Gitea", "Portainer"], settings.Recipes().Select(recipe => recipe.App));
        Assert.All(settings.Recipes(), recipe => Assert.Contains(recipe.Settings, setting => setting.Value == settings.BindDn));
        Assert.Contains("(sAMAccountName=%uid)", settings.Recipes().First(recipe => recipe.App == "Nextcloud").Settings.Select(setting => setting.Value).Single(value => value.Contains("%uid", StringComparison.Ordinal)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("DC1", "example.test", "dc1.example.test")]
    [InlineData("dc1.example.test", "example.test", "dc1.example.test")]
    [InlineData("DC1", null, "dc1")]
    [InlineData(null, "example.test", "your-directory-server")]
    public void The_server_name_is_the_brokers_machine_with_its_domain(string? machine, string? domain, string expected) =>
        Assert.Equal(expected, LdapAppSettings.Fqdn(machine, domain));

    [Fact]
    public void An_admin_override_sets_the_server_and_StartTLS_changes_the_port()
    {
        var settings = LdapAppSettings.For("DC1", "example.test", "DC=x", "CN=a", hostOverride: " nas.lan ", ldaps: false);

        Assert.Equal("nas.lan", settings.Host);
        Assert.Equal(389, settings.Port);
        Assert.Equal("ldap://nas.lan:389", settings.Url);
    }

    [Fact]
    public async Task Creating_an_app_makes_the_OU_the_group_and_a_user_in_it_and_reuses_them_for_the_next_app()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var connector = scope.ServiceProvider.GetRequiredService<AppConnector>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        var first = await connector.CreateAsync(principal, "Jellyfin", ct);
        var second = await connector.CreateAsync(principal, "Gitea", ct);
        var again = await connector.CreateAsync(principal, "jellyfin", ct);

        Assert.True(first.App is not null, $"{first.ErrorCode}: {first.ErrorMessage}");
        Assert.Equal(["SHIP Apps (OU)", "SHIP App Readers (group)"], first.Made);
        Assert.Equal("CN=App: Jellyfin,OU=SHIP Apps," + FakeDirectory.DomainDn, first.App.BindDn);
        Assert.Equal(FakeDirectory.DomainDn, first.App.BaseDn);
        Assert.Equal(32, first.App.Password.Length);
        Assert.NotNull(second.App);
        Assert.Empty(second.Made);
        Assert.NotEqual(first.App.Password, second.App.Password);
        Assert.Null(again.App);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, again.ErrorCode);

        var names = portal.Directory.ObjectDistinguishedNames().ToList();
        Assert.Contains("OU=SHIP Apps," + FakeDirectory.DomainDn, names);
        Assert.Contains("CN=SHIP App Readers,OU=SHIP Apps," + FakeDirectory.DomainDn, names);
        Assert.Contains("CN=App: Gitea,OU=SHIP Apps," + FakeDirectory.DomainDn, names);
    }

    [Fact]
    public async Task A_deleted_OU_is_made_again_with_a_note_and_one_SHIP_didnt_make_is_refused()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var connector = scope.ServiceProvider.GetRequiredService<AppConnector>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        Assert.NotNull((await connector.CreateAsync(principal, "Jellyfin", ct)).App);
        foreach (var dn in portal.Directory.ObjectDistinguishedNames().Where(dn => dn.Contains("OU=SHIP Apps,", StringComparison.Ordinal)).ToList())
        {
            portal.Directory.Delete(portal.Directory.Object(dn).Id);
        }

        var again = await connector.CreateAsync(principal, "Gitea", ct);

        Assert.True(again.App is not null, $"{again.ErrorCode}: {again.ErrorMessage}");
        Assert.Contains(again.App.Notes, note => note.StartsWith("The SHIP Apps OU SHIP made before no longer exists", StringComparison.Ordinal));
        Assert.Contains(again.App.Notes, note => note.StartsWith("The SHIP App Readers group SHIP made before no longer exists", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_OU_SHIP_didnt_make_gets_no_app_accounts()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        portal.Directory.AddOu("OU=SHIP Apps," + FakeDirectory.DomainDn);
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var connector = scope.ServiceProvider.GetRequiredService<AppConnector>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        var outcome = await connector.CreateAsync(principal, "Jellyfin", ct);

        Assert.Null(outcome.App);
        Assert.StartsWith("There's already an OU called SHIP Apps that SHIP didn't make", outcome.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(outcome.Made);
    }

    [Fact]
    public async Task Two_admins_connecting_their_first_apps_at_once_both_get_one()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var connector = scope.ServiceProvider.GetRequiredService<AppConnector>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        var outcomes = await Task.WhenAll(connector.CreateAsync(principal, "Jellyfin", ct), connector.CreateAsync(principal, "Gitea", ct));

        Assert.All(outcomes, outcome => Assert.True(outcome.App is not null, $"{outcome.ErrorCode}: {outcome.ErrorMessage}"));
        Assert.Equal(["SHIP Apps (OU)", "SHIP App Readers (group)"], outcomes.SelectMany(outcome => outcome.Made).Order(StringComparer.Ordinal).Reverse());
    }

    [Fact]
    public async Task Where_the_objects_are_limited_the_menu_offers_it_and_it_connects_an_app()
    {
        // As with the built-in directory, whose Linux broker offers objects only in part.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        portal.Directory.ObjectsLimited = true;
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn));
        var ct = TestContext.Current.CancellationToken;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var connector = scope.ServiceProvider.GetRequiredService<AppConnector>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        var outcome = await connector.CreateAsync(principal, "Jellyfin", ct);

        Assert.True(outcome.App is not null, $"{outcome.ErrorCode}: {outcome.ErrorMessage}");
        // Only the honest note: this connection writes no permissions.
        Assert.Equal(["This directory connection can't set permissions, so the OU isn't protected from accidental deletion."], outcome.App.Notes);
        var limited = AdminShell.SectionsFor(ShipMode.Home).Where(section => AdminShell.OfferedWithLimitedObjects.Contains(section.Href));
        Assert.Contains(AdminShell.ConnectApp.Href, limited.Select(section => section.Href));
    }

    [Fact]
    public async Task The_page_is_at_its_stable_address_and_never_shows_a_password_before_one_is_made()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var modes = portal.Factory.Services.GetRequiredService<ShipModeStore>();

        var company = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/apps/connect", UriKind.Relative), ct));
        var companyUsers = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);
        modes.Save(new ModeChoice(ShipMode.Home));
        var home = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/apps/connect", UriKind.Relative), ct));

        Assert.Contains("Connect an app", company, StringComparison.Ordinal);
        Assert.Contains("Create read-only account", company, StringComparison.Ordinal);
        Assert.Contains("href=\"/settings/OidcClients\"", company, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/apps/connect\"", companyUsers, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/apps/connect\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Copy the password now", home, StringComparison.Ordinal);
    }
}
