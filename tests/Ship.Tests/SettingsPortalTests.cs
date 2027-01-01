using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryFeed;
using Ship.Broker.Core.Oidc;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Settings;
using Ship.Portal.Components.Pages;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class SettingsPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    // The 8-byte PNG signature and a little more, which is all the portal checks before storing it.
    private static readonly byte[] Png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52];

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username = "jordan.langley")
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<HttpResponseMessage> UploadLogoAsync(HttpClient browser, byte[] image)
    {
        var token = PortalWithBroker.AntiforgeryToken(await browser.GetStringAsync(new Uri("/signin", UriKind.Relative)));
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(token), "__RequestVerificationToken");
        var file = new ByteArrayContent(image);
        file.Headers.ContentType = new MediaTypeHeaderValue("image/png");
        form.Add(file, BrandingEndpoints.LogoField, "logo.png");
        return await browser.PostAsync(new Uri(BrandingEndpoints.UploadPath, UriKind.Relative), form);
    }

    [Fact]
    public async Task A_directory_feed_stopped_by_a_group_is_warned_about_on_the_apps_row_and_at_the_top()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy)
        {
            ["OidcClients:Issuer"] = "https://ship.example.test",
            ["OidcClients:Clients:0:ClientId"] = "homeport",
            ["OidcClients:Clients:0:Name"] = "HomePort",
            ["OidcClients:Clients:0:RedirectUris:0"] = "https://home.example.test/callback",
            ["OidcClients:Clients:0:AllowedGroups:0"] = "everyone",
            ["OidcClients:Clients:0:AllowedScopes:0"] = "openid",
            ["OidcClients:Clients:0:GroupClaimFilter:0"] = "Bosses",
            ["OidcClients:Clients:0:DirectoryFeed"] = "true",
            ["OidcClients:Clients:0:ClientSecretHash"] = new string('a', 64),
        };
        IServiceProvider? broker = null;
        await using var portal = await PortalWithBroker.StartAsync(
            policy: policy,
            brokerServices: services => services.AddSingleton<IDirectoryFeedSource>(new EmptyFeedSource()),
            brokerBuilt: provider => broker = provider);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var client = broker!.GetRequiredService<IOptionsMonitor<OidcClientsPolicy>>().CurrentValue.Clients[0];
        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() =>
            broker!.GetRequiredService<DirectoryFeed>().SnapshotAsync(DirectoryFeedScope.For(client), null, 10, ct));

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/OidcClients", UriKind.Relative), ct));

        Assert.Equal(2, page.Split("The directory feed of HomePort has stopped").Length - 1);
    }

    private sealed class EmptyFeedSource : IDirectoryFeedSource
    {
        public Task<IReadOnlyList<FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<FeedSourceUser>>([]);

        public Task<IReadOnlyList<FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<FeedSourceGroup>>([]);
    }

    [Fact]
    public async Task Settings_need_a_signed_in_user()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/settings/Recovery", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fsettings%2FRecovery", response.Headers.Location?.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Other Admins", "Admins only")]
    [InlineData(null, "Settings are turned off")]
    public async Task Non_admins_are_refused_and_see_no_settings(string? group, string message)
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = group, ["Mail:Host"] = "mail.secret.test" });
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/settings/Mail", UriKind.Relative), ct);
        var page = await response.Content.ReadAsStringAsync(ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(message, page, StringComparison.Ordinal);
        Assert.DoesNotContain("mail.secret.test", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/settings\"", home, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admins_get_the_link_the_tile_and_each_section_built_from_the_broker_policy()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Registration:MaxPerHour"] = "42" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        var registration = await browser.GetStringAsync(new Uri("/settings/Registration", UriKind.Relative), ct);
        var mail = await browser.GetStringAsync(new Uri("/settings/mail", UriKind.Relative), ct);
        var general = await browser.GetStringAsync(new Uri("/settings", UriKind.Relative), ct);

        Assert.Contains("aria-label=\"Settings\"", home, StringComparison.Ordinal);
        Assert.Contains("class=\"ship-tile-link\" href=\"/settings\"", home, StringComparison.Ordinal);
        foreach (var title in new[] { "Directory admin", "Self-registration", "Forgotten passwords", "Profile editing", "Mail", "Broker", "General" })
        {
            Assert.Contains(title, registration, StringComparison.Ordinal);
        }

        Assert.Contains("New accounts per hour", registration, StringComparison.Ordinal);
        Assert.Contains("value=\"42\"", registration, StringComparison.Ordinal);
        Assert.Contains("Default: 10", registration, StringComparison.Ordinal);
        Assert.Contains("Send test email", mail, StringComparison.Ordinal);
        Assert.Contains("nowhere to keep it", mail, StringComparison.Ordinal);
        Assert.Contains("Site name", general, StringComparison.Ordinal);
        Assert.Contains("Home and homelab", general, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_menu_groups_sections_by_job_and_sets_real_work_apart_from_tests()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Notifications", UriKind.Relative), TestContext.Current.CancellationToken));

        int At(string text)
        {
            var index = page.IndexOf(text, StringComparison.Ordinal);
            Assert.True(index >= 0, $"Missing: {text}");
            return index;
        }

        // Each section sits under the heading of the job it's for, in the menu and in the phone's list.
        Assert.True(At(">Sign-in & security<") < At("href=\"/settings/Authenticator\""));
        Assert.True(At(">Directory<") < At("href=\"/settings/AdminDelegation\""));
        Assert.True(At(">Email & notifications<") < At("href=\"/settings/Mail\""));
        Assert.True(At("href=\"/settings/Mail\"") < At(">Directory<"));
        Assert.Contains("<optgroup label=\"Email & notifications\">", page, StringComparison.Ordinal);

        // Tests and previews come first; what does real work is set apart after them.
        Assert.True(At(SettingsActionPanels.TestsTitle) < At("Preview reminders"));
        Assert.True(At("Preview reminders") < At(SettingsActionPanels.LiveTitle));
        Assert.True(At(SettingsActionPanels.LiveTitle) < At("Send reminders now"));
        Assert.DoesNotContain("Check these settings", page, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_the_brokers_known_tests_count_as_tests_and_anything_else_asks_first()
    {
        IServiceProvider? broker = null;
        TestBroker.Create(new FakeDirectory(), TestBroker.Clock(), built: provider => broker = provider);
        var actions = broker!.GetServices<Ship.Broker.Core.Settings.ISettingsAction>().ToList();

        Assert.NotEmpty(actions);
        Assert.All(actions, action => Assert.Equal(action.Info.Key is "send-reminders" or "run-cleanup", SettingsActionPanels.IsLive(action.Section, action.Info.Key)));
        Assert.True(SettingsActionPanels.IsLive("Mail", "purge-queue"), "an action a newer broker adds");
        Assert.True(SettingsActionPanels.IsLive("Recovery", "send-test-email"), "a test's key in another section");

        var panels = SettingsActionPanels.Build("Mail",
            [new Ship.Channel.SettingsActionInfo("send-test-email", "Send test email"), new Ship.Channel.SettingsActionInfo("purge-queue", "Empty the queue", InputLabel: "Type PURGE")],
            (_, _, _) => Task.FromResult(new Ship.Channel.SettingsActionResult(true, "Done.")));
        Assert.Equal([SettingsActionPanels.TestsTitle, SettingsActionPanels.LiveTitle], panels.Select(panel => panel.Title));
        Assert.True(Assert.Single(panels[1].Actions!).Live);
    }

    [Fact]
    public async Task The_delegation_settings_point_to_browse_only_where_the_console_can_browse()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var withObjects = await browser.GetStringAsync(new Uri("/settings/AdminDelegation", UriKind.Relative), ct);
        portal.Directory.ObjectsAvailable = false;
        // A fresh visit asks the broker again (the capabilities are cached for a while).
        using var other = await SignInAsync(portal);
        var withoutObjects = await other.GetStringAsync(new Uri("/settings/AdminDelegation", UriKind.Relative), ct);

        Assert.Contains("href=\"/admin/browse\"", withObjects, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/browse\"", withoutObjects, StringComparison.Ordinal);
        Assert.Contains("needs the SHIP broker on a domain controller", withoutObjects, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_Emails_section_previews_the_saved_wording_with_sample_values_encoded()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy)
        {
            ["MailTemplates:Templates:0:Mail"] = "RecoveryCode",
            ["MailTemplates:Templates:0:Body"] = "Hello <b>{DisplayName}</b>,\n\n{Code}",
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);

        var page = await browser.GetStringAsync(new Uri("/settings/MailTemplates", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("Password reset code (changed)", page, StringComparison.Ordinal);
        Assert.Contains("<p>Hello &lt;b&gt;Jane Doe&lt;/b&gt;,</p>", page, StringComparison.Ordinal);
        Assert.Contains($"<p style=\"{Ship.Core.Mail.MailTemplateText.HighlightStyle}\">12345678</p>", page, StringComparison.Ordinal);
        Assert.Contains("Send me a test", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Check these settings", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_section_policy_json_refuses_is_shown_as_an_error_without_a_form()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Recovery:AllowedOu:0"] = "OU=Staff,DC=example,DC=test" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var recovery = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Recovery", UriKind.Relative), ct));
        var profile = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Profile", UriKind.Relative), ct));

        Assert.Contains("These settings can't be read from policy.json", recovery, StringComparison.Ordinal);
        Assert.Contains("Recovery:AllowedOu", recovery, StringComparison.Ordinal);
        Assert.Contains("Reset this section to defaults", recovery, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-settings-fields", recovery, StringComparison.Ordinal);
        Assert.Contains("ship-settings-fields", profile, StringComparison.Ordinal);
        Assert.DoesNotContain("Reset this section to defaults", profile, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_hand_edit_the_broker_refused_is_shown_at_the_top_with_the_reader_message()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file);
        using var browser = await SignInAsync(portal);
        file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Profile": { "PhotoEnabld": false } }""");

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Profile", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("policy.json has a change the broker couldn't read", page, StringComparison.Ordinal);
        Assert.Contains("Profile:PhotoEnabld", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_section_that_finishes_loading_after_the_admin_opened_another_is_dropped()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        // The admin check is remembered per user, so the hold below lands on Registration's settings.get.
        Assert.True((await services.GetRequiredService<AdminClient>().GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var held = 0;
        portal.Directory.BeforeMembershipCheck = () =>
        {
            if (Interlocked.Increment(ref held) != 1)
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return release.Task;
        };

        // The page's own load, driven directly: Registration's answer is held back until the admin has opened Profile.
        var page = new SettingsPage();
        SetMember(page, "Admin", services.GetRequiredService<AdminClient>());
        SetMember(page, "SettingsApi", services.GetRequiredService<SettingsClient>());
        typeof(SettingsPage).GetField("_user", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(page, user);
        SetMember(page, nameof(SettingsPage.Section), "Registration");
        var first = LoadAsync(page);
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
        SetMember(page, nameof(SettingsPage.Section), "Profile");
        await LoadAsync(page);
        release.SetResult();
        await first;

        Assert.Equal("Profile", page.View?.Details?.Key);

        static void SetMember(object target, string name, object value) =>
            target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(target, value);

        static Task LoadAsync(SettingsPage page) =>
            (Task)typeof(SettingsPage).GetMethod("LoadAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, null)!;
    }

    [Fact]
    public async Task Going_back_to_the_section_already_shown_drops_the_load_still_running_for_another()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        Assert.True((await services.GetRequiredService<AdminClient>().GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var checks = 0;
        portal.Directory.BeforeMembershipCheck = () =>
        {
            // The first settings.get (Registration) runs through; the second (Profile) is held.
            if (Interlocked.Increment(ref checks) != 2)
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return release.Task;
        };

        var page = new SettingsPage();
        SetMember(page, "Admin", services.GetRequiredService<AdminClient>());
        SetMember(page, "SettingsApi", services.GetRequiredService<SettingsClient>());
        typeof(SettingsPage).GetField("_user", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(page, user);
        SetMember(page, nameof(SettingsPage.Section), "Registration");
        await LoadAsync(page);
        Assert.Equal("Registration", page.View?.Details?.Key);

        SetMember(page, nameof(SettingsPage.Section), "Profile");
        var profile = LoadAsync(page);
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
        // Back to Registration: its details are already on screen, so no load starts.
        SetMember(page, nameof(SettingsPage.Section), "Registration");
        release.SetResult();
        await profile;

        Assert.Equal("Registration", page.View?.Details?.Key);

        static void SetMember(object target, string name, object value) =>
            target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(target, value);

        static Task LoadAsync(SettingsPage page) =>
            (Task)typeof(SettingsPage).GetMethod("LoadAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, null)!;
    }

    [Fact]
    public async Task A_save_locks_the_editors_and_its_answer_is_dropped_once_the_admin_opened_another_section()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        Assert.True((await services.GetRequiredService<AdminClient>().GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);

        var page = new SettingsPage();
        SetMember(page, "Admin", services.GetRequiredService<AdminClient>());
        SetMember(page, "SettingsApi", services.GetRequiredService<SettingsClient>());
        SetMember(page, "Time", services.GetRequiredService<TimeProvider>());
        SetMember(page, "Panels", Array.Empty<ISettingsPanel>());
        SetMember(page, "FramedAudit", services.GetRequiredService<Ship.Portal.Embedding.FramedAuditor>());
        var state = new Ship.Portal.Components.Settings.SettingsEditState { SearchAsync = (_, _, _) => Task.FromResult<IReadOnlyList<Ship.Channel.SettingsDirectoryEntry>>([]) };
        SetField(page, "_user", user);
        SetField(page, "_state", state);
        SetMember(page, nameof(SettingsPage.Section), "Registration");
        await Invoke(page, "LoadAsync");
        await Invoke(page, "PrepareSectionAsync");
        Assert.False(state.Disabled);

        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var held = 0;
        portal.Directory.BeforeMembershipCheck = () =>
        {
            if (Interlocked.Increment(ref held) != 1)
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return release.Task;
        };

        // Registration's save is held; meanwhile the editors are locked, and the admin opens Profile.
        var save = Invoke(page, "SaveAsync", page.View!.Details!);
        bool lockedWhileSaving;
        try
        {
            await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
            lockedWhileSaving = state.Disabled;
            SetMember(page, nameof(SettingsPage.Section), "Profile");
            await Invoke(page, "LoadAsync");
            await Invoke(page, "PrepareSectionAsync");
        }
        finally
        {
            release.TrySetResult();
        }

        await save;

        Assert.True(lockedWhileSaving);

        Assert.Equal("Profile", page.View?.Details?.Key);
        Assert.StartsWith("Profile:", (string?)GetField(page, "_draftFor"), StringComparison.Ordinal);
        Assert.False(state.Disabled);

        static void SetMember(object target, string name, object value) =>
            target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(target, value);

        static void SetField(object target, string name, object value) =>
            target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(target, value);

        static object? GetField(object target, string name) =>
            target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(target);

        static Task Invoke(SettingsPage page, string method, params object[] arguments) =>
            (Task)typeof(SettingsPage).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, arguments)!;
    }

    [Theory]
    [InlineData("general")]
    [InlineData("broker")]
    [InlineData("import")]
    public async Task The_portals_own_sections_ask_the_broker_again_instead_of_trusting_the_access_shown_before(string section)
    {
        // Admins may only use Settings from 10.0.0.0/8, and this browser's address can't be vouched for.
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Admin:AllowedNetworks:0"] = "10.0.0.0/8" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));

        var page = new SettingsPage();
        typeof(SettingsPage).GetProperty("Admin", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(page, services.GetRequiredService<AdminClient>());
        typeof(SettingsPage).GetProperty("SettingsApi", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(page, services.GetRequiredService<SettingsClient>());
        typeof(SettingsPage).GetField("_user", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(page, user);
        typeof(SettingsPage).GetProperty(nameof(SettingsPage.Section))!.SetValue(page, section);
        // As handed over from an earlier visit (prerendering, or before a reconnect from another network).
        page.View = new SettingsPage.SettingsView(SettingsPage.Gate.Allowed, []);

        await (Task)typeof(SettingsPage).GetMethod("OnParametersSetAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, null)!;

        Assert.Equal(SettingsPage.Gate.OutsideNetworks, page.View?.Gate);
    }

    [Fact]
    public void A_logo_upload_never_deletes_the_logo_it_just_saved()
    {
        using var folder = new TempDirectory();
        // Two uploads that end up with the same name (what millisecond timestamps used to give).
        var sameName = new BrandingStore(folder.Path, () => "00000000000000000001");
        Assert.Null(sameName.SaveLogo(Png));
        Assert.Null(sameName.SaveLogo(Png));

        var store = new BrandingStore(Path.Combine(folder.Path, "random"));
        Assert.Null(store.SaveLogo(Png));
        var first = store.Current.LogoFile!;
        Assert.Null(store.SaveLogo(Png));

        Assert.NotNull(sameName.ReadLogo());
        Assert.Matches(@"\Alogo-[0-9]{20}\.png\z", store.Current.LogoFile);
        Assert.NotEqual(first, store.Current.LogoFile);
        Assert.False(File.Exists(Path.Combine(folder.Path, "random", "branding", first)));
        Assert.NotNull(store.ReadLogo());
    }

    [Fact]
    public async Task Authorizing_a_change_always_asks_the_broker_even_with_an_admin_answer_cached()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        var admin = services.GetRequiredService<AdminClient>();
        Assert.True((await admin.GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);
        Assert.True((await admin.AuthorizeChangeAsync(user, ct)).Allowed);

        // Jordan leaves the admin group; the cached answer still says admin, but a change is checked with the broker.
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Remove(FakeDirectory.Jordan.Sid);
        var checks = 0;
        portal.Directory.BeforeMembershipCheck = () =>
        {
            Interlocked.Increment(ref checks);
            return Task.CompletedTask;
        };

        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(user, ct);

        Assert.False(allowed);
        Assert.Equal(Ship.Channel.AdminErrorCodes.NotAdmin, errorCode);
        Assert.Equal(1, checks);
        Assert.False((await admin.GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);
    }

    [Fact]
    public async Task A_portal_change_from_a_click_in_a_frame_needs_the_click_guards_pass_and_reading_capabilities_does_not()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        var admin = services.GetRequiredService<AdminClient>();
        var guard = services.GetRequiredService<Ship.Portal.Embedding.FrameGuard>();
        guard.Start(framed: true);

        // A click the page's guard didn't report: the capabilities read fine, the change (General settings, the logo,
        // unpairing, direct LDAP off, the mode) is refused.
        using (guard.Enter())
        {
            Assert.True((await admin.GetCapabilitiesAsync(user, ct)).Value?.IsAdmin);
            Assert.Equal((false, Ship.Portal.Embedding.FrameGuard.Refused), await admin.AuthorizeChangeAsync(user, ct));
        }

        // A click it reported: allowed, once.
        guard.Passed(visible: true, spared: false);
        using (guard.Enter())
        {
            Assert.True((await admin.AuthorizeChangeAsync(user, ct)).Allowed);
        }

        using (guard.Enter())
        {
            Assert.Equal(Ship.Portal.Embedding.FrameGuard.Refused, (await admin.AuthorizeChangeAsync(user, ct)).ErrorCode);
        }
    }

    [Fact]
    public async Task Sign_in_with_Microsoft_shows_what_the_app_registration_needs()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var certificate = portal.Factory.Services.GetRequiredService<EntraClientCertificate>();

        var before = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/EntraSignIn", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("http://localhost/auth/entra/callback", before, StringComparison.Ordinal);
        // Showing the page makes nothing: an admin creates the certificate with the button.
        Assert.Contains("Create certificate", before, StringComparison.Ordinal);
        Assert.DoesNotContain("/admin/settings/entra/certificate", before, StringComparison.Ordinal);
        Assert.Null(certificate.Current);

        certificate.Create();
        var after = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/EntraSignIn", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("Certificate thumbprint", after, StringComparison.Ordinal);
        Assert.Contains("/admin/settings/entra/certificate", after, StringComparison.Ordinal);
        Assert.DoesNotContain("Create certificate", after, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unknown_section_says_so_and_offers_to_try_again()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Nope", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("There's no such settings section", page, StringComparison.Ordinal);
        Assert.Contains("Try again", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_admins_can_upload_a_logo_and_everyone_sees_it_and_the_new_name()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        using var anonymous = portal.CreateBrowser();
        using var admin = await SignInAsync(portal);
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        using var refused = await UploadLogoAsync(admin, Png);
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Add(FakeDirectory.Jordan.Sid);

        using var notAnImage = await UploadLogoAsync(admin, "<svg onload=alert(1)>"u8.ToArray());
        using var saved = await UploadLogoAsync(admin, Png);
        portal.Factory.Services.GetRequiredService<BrandingStore>().Save("Langley Family", "Home network", "#7c3aed");
        using var logo = await anonymous.GetAsync(new Uri(BrandingEndpoints.LogoPath, UriKind.Relative), ct);
        var signIn = WebUtility.HtmlDecode(await anonymous.GetStringAsync(new Uri("/signin", UriKind.Relative), ct));

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, notAnImage.StatusCode);
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.Equal("image/png", logo.Content.Headers.ContentType?.MediaType);
        Assert.Equal(Png, await logo.Content.ReadAsByteArrayAsync(ct));
        Assert.Contains("Langley Family", signIn, StringComparison.Ordinal);
        Assert.Contains("<title>Sign in · Langley Family</title>", signIn, StringComparison.Ordinal);
        Assert.Contains("/branding/logo?v=", signIn, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Setup_points_a_paired_portal_to_Settings_instead_of_deleting_files()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Factory.Services.GetRequiredService<BrokerTrustStore>().Trust(new string('a', 64), DateTimeOffset.UtcNow);
        using var browser = portal.CreateBrowser();

        var setup = await browser.GetStringAsync(new Uri("/setup", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("href=\"/settings/broker\"", setup, StringComparison.Ordinal);
        Assert.DoesNotContain("delete <code>broker.json</code>", setup, StringComparison.Ordinal);
    }
}
