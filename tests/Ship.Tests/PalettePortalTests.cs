using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.Components.Layout;
using Ship.Portal.Favorites;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class PalettePortalTests
{
    private static readonly PaletteAccess SelfService = new(false, false, false, false, true);
    private static readonly PaletteAccess Admin = new(true, true, false, false, true);

    private static readonly AdminUserSummary Jane = new(Guid.NewGuid(), "S-1-5-21-1-2-3-1104", "Jane Doe", "jane.doe", "jane.doe@example.test", null,
        "example.test/Staff", Enabled: true, LockedOut: true, IsProtected: false);

    private static readonly AdminUserSummary Dana = new(Guid.NewGuid(), "S-1-5-21-1-2-3-1105", "Dana Admin", "dana.admin", "dana.admin@example.test", null,
        "example.test/Admins", Enabled: true, LockedOut: true, IsProtected: true);

    private static readonly AdminObjectSummary Staff = new(Guid.NewGuid(), AdminObjectKind.Group, "Staff", "CN=Staff,DC=example,DC=test", "example.test");

    private static readonly AdminPin Pinned = new(PinKind.Group, Staff.Id.ToString("D"), "Staff", "Group");

    private static PaletteDirectory Found(string query) => new(query, [Jane, Dana], [Staff], []);

    [Fact]
    public void A_verb_on_its_own_offers_the_list_to_pick_from()
    {
        Assert.Equal("/admin/users", PaletteCatalog.Build(Admin, "reset", [], null)[0].Href);
        Assert.Contains(PaletteCatalog.Build(Admin, "unlock", [], null), item => item.Href == "/admin/queries/run/locked-out-users");
        // No saved queries without directory objects, and neither page for someone who isn't an admin.
        Assert.DoesNotContain(PaletteCatalog.Build(Admin with { DirectoryObjects = false }, "unlock", [], null), item => item.Href == "/admin/queries/run/locked-out-users");
        Assert.DoesNotContain(PaletteCatalog.Build(SelfService, "reset", [], null), item => item.Href.StartsWith("/admin", StringComparison.Ordinal));
    }

    [Fact]
    public void Someone_who_isnt_an_admin_gets_only_their_own_pages_whatever_is_passed_in()
    {
        foreach (var query in new[] { "", "a", "users", "settings", "jane", "unlock jane", "reset jane", "staff" })
        {
            var items = PaletteCatalog.Build(SelfService, query, [Pinned], Found(PaletteCatalog.Parse(query).Name));

            Assert.All(items, item => Assert.DoesNotMatch("^/(admin|settings|setup|helpdesk)", item.Href));
            Assert.DoesNotContain(items, item => item.Group is PaletteCatalog.PinnedGroup or PaletteCatalog.UsersGroup or PaletteCatalog.ActionsGroup);
            Assert.Null(PaletteCatalog.DirectoryQuery(SelfService, query));
        }

        Assert.Equal(["/", "/me", "/password", "/people"], PaletteCatalog.Build(SelfService, "", [], null).Select(item => item.Href));
        Assert.DoesNotContain(PaletteCatalog.Build(SelfService with { PeopleEnabled = false }, "people", [], null), item => item.Href == "/people");
        Assert.Contains(PaletteCatalog.Build(SelfService with { IsHelpdesk = true }, "helpdesk", [], null), item => item.Href == "/helpdesk");
    }

    [Fact]
    public void Home_mode_calls_users_people()
    {
        var home = Admin with { Home = true };

        foreach (var query in new[] { "add a person", "new person", "new user" })
        {
            var add = Assert.Single(PaletteCatalog.Build(home, query, [], null), item => item.Href == "/admin/users/new");
            Assert.Equal(("Add a person", "People and apps"), (add.Label, add.Detail));
            Assert.DoesNotContain(PaletteCatalog.Build(home, query, [], null), item => item.Href == "/admin/new/user");
        }

        foreach (var query in new[] { "people", "users" })
        {
            Assert.Contains(PaletteCatalog.Build(home, query, [], null), item => item is { Href: "/admin/users", Label: "People", Detail: "People and apps" });
        }

        var found = PaletteCatalog.Build(home, "jan", [], Found("jan"));
        Assert.Contains(found, item => item.Group == PaletteCatalog.PeopleGroup && item.Href == $"/admin/users/{Jane.Id:D}");
        Assert.DoesNotContain(found, item => item.Group == PaletteCatalog.UsersGroup);
    }

    [Fact]
    public void An_admin_gets_the_console_settings_pins_and_the_directory()
    {
        Assert.Contains(PaletteCatalog.Build(Admin, "groups", [], null), item => item.Href == "/admin/groups");
        Assert.Contains(PaletteCatalog.Build(Admin, "smtp", [], null), item => item.Href == "/settings/Mail");
        Assert.Contains(PaletteCatalog.Build(Admin, "", [Pinned], null), item => item.Group == PaletteCatalog.PinnedGroup && item.Href == $"/admin/objects/{Staff.Id:D}");

        var items = PaletteCatalog.Build(Admin, "a", [], Found("a"));
        Assert.DoesNotContain(items, item => item.Group == PaletteCatalog.UsersGroup);

        items = PaletteCatalog.Build(Admin, "jan", [], Found("jan"));
        Assert.Contains(items, item => item.Group == PaletteCatalog.UsersGroup && item.Href == $"/admin/users/{Jane.Id:D}");
        Assert.Contains(items, item => item.Group == PaletteCatalog.GroupsGroup && item.Href == $"/admin/objects/{Staff.Id:D}");
        Assert.Contains(items, item => item.Label == "Reset password for Jane Doe" && item.Href == $"/admin/users/{Jane.Id:D}?do=reset");
        Assert.Contains(items, item => item.Label == "Unlock Jane Doe" && item.Href == $"/admin/users/{Jane.Id:D}?do=unlock");

        // Direct LDAP mode: users only.
        // A limited connection (the Linux broker) lists Groups and Browse, and no page it refuses.
        var limited = Admin with { DirectoryObjects = false, ObjectsLimited = true };
        Assert.Contains(PaletteCatalog.Build(limited, "groups", [], null), item => item.Href == "/admin/groups");
        Assert.Contains(PaletteCatalog.Build(limited, "browse", [], null), item => item.Href == "/admin/browse");
        Assert.DoesNotContain(PaletteCatalog.Build(limited, "computers", [], null), item => item.Href == "/admin/computers");
        Assert.DoesNotContain(PaletteCatalog.Build(Admin with { DirectoryObjects = false }, "groups", [], null), item => item.Href == "/admin/groups");

        // Users only also means no new accounts; a limited connection creates them.
        Assert.DoesNotContain(PaletteCatalog.Build(Admin with { DirectoryObjects = false }, "new user", [], null), item => item.Href == "/admin/new/user");
        Assert.Contains(PaletteCatalog.Build(limited, "new user", [], null), item => item.Href == "/admin/new/user");

        items = PaletteCatalog.Build(Admin with { DirectoryObjects = false }, "jan", [], Found("jan"));
        Assert.DoesNotContain(items, item => item.Group == PaletteCatalog.GroupsGroup || item.Href == "/admin/groups");
    }

    [Fact]
    public void Quick_actions_are_only_offered_where_the_page_would_allow_them_and_only_for_the_search_shown()
    {
        var unlock = PaletteCatalog.Build(Admin, "unlock da", [], Found("da"));
        Assert.Equal(["Unlock Jane Doe"], unlock.Select(item => item.Label));

        var allowed = PaletteCatalog.Build(Admin with { AllowProtectedAccounts = true }, "reset password for da", [], Found("da"));
        Assert.Equal(["Reset password for Jane Doe", "Reset password for Dana Admin"], allowed.Select(item => item.Label));

        // krbtgt and the RODC ones never get quick actions, even where protected accounts may be changed.
        var krbtgt = Dana with { Id = Guid.NewGuid(), Sid = "S-1-5-21-1-2-3-502", DisplayName = "krbtgt", SamAccountName = "krbtgt" };
        var rodc = Dana with { Id = Guid.NewGuid(), Sid = "S-1-5-21-1-2-3-1201", DisplayName = "krbtgt_41234", SamAccountName = "krbtgt_41234" };
        var system = PaletteCatalog.Build(Admin with { AllowProtectedAccounts = true }, "krbtgt", [], new PaletteDirectory("krbtgt", [krbtgt, rodc], [], []));
        Assert.DoesNotContain(system, item => item.Group == PaletteCatalog.ActionsGroup);
        Assert.Equal(2, system.Count(item => item.Group == PaletteCatalog.UsersGroup));

        // Results of an older search never show for what's typed now.
        Assert.DoesNotContain(PaletteCatalog.Build(Admin, "jane", [], Found("jan")), item => item.Group is PaletteCatalog.UsersGroup or PaletteCatalog.ActionsGroup);
    }

    [Theory]
    [InlineData("reset", PaletteUserAction.ResetPassword)]
    [InlineData("unlock", PaletteUserAction.Unlock)]
    [InlineData("delete", null)]
    [InlineData("UNLOCK", null)]
    [InlineData(null, null)]
    public void A_user_page_only_opens_the_dialogs_the_palette_names(string? value, PaletteUserAction? expected) =>
        Assert.Equal(expected, PaletteCatalog.ActionOf(value));

    [Fact]
    public void Pins_are_kept_per_admin_under_a_hash_of_their_sid_and_are_bounded()
    {
        using var data = new TempDirectory();
        var pins = new AdminPins(data.Path, NullLogger<AdminPins>.Instance);
        var jordan = AdminPins.KeyFor("S-1-5-21-1-2-3-1103")!;
        var dana = AdminPins.KeyFor("S-1-5-21-1-2-3-1105")!;

        Assert.Equal(PinOutcome.Pinned, pins.Pin(jordan, Pinned));
        Assert.Equal(PinOutcome.AlreadyPinned, pins.Pin(jordan, Pinned with { Target = Pinned.Target.ToUpperInvariant() }));
        Assert.Empty(pins.List(dana));
        var file = Assert.Single(Directory.GetFiles(Path.Combine(data.Path, AdminPins.FolderName)));
        Assert.DoesNotContain("1103", file, StringComparison.Ordinal);
        Assert.Equal(jordan, Path.GetFileNameWithoutExtension(file));

        for (var i = 1; i < AdminPins.MaxPins; i++)
        {
            Assert.Equal(PinOutcome.Pinned, pins.Pin(jordan, new AdminPin(PinKind.User, Guid.NewGuid().ToString("D"), new string('x', 500))));
        }

        Assert.Equal(PinOutcome.Full, pins.Pin(jordan, new AdminPin(PinKind.User, Guid.NewGuid().ToString("D"), "One too many")));
        Assert.Equal(AdminPins.MaxPins, pins.List(jordan).Count);
        Assert.All(pins.List(jordan), pin => Assert.True(pin.Label.Length <= AdminPins.MaxLabelLength));

        // A fresh portal reads them back the same.
        Assert.Equal(pins.List(jordan), new AdminPins(data.Path, NullLogger<AdminPins>.Instance).List(jordan));
        Assert.True(pins.Unpin(jordan, PinKind.Group, Pinned.Target));
        Assert.Equal(AdminPins.MaxPins - 1, pins.List(jordan).Count);
    }

    [Theory]
    [InlineData(PinKind.User, "not-a-guid", "Jane")]
    [InlineData(PinKind.User, "00000000-0000-0000-0000-000000000000", "Jane")]
    [InlineData(PinKind.Query, "../../settings", "Query")]
    [InlineData(PinKind.Query, "Locked-Out", "Query")]
    [InlineData(PinKind.Group, "3f1c2a0e-6b1d-4c8e-9a3b-0d6f1e2a4b5c", "   ")]
    [InlineData((PinKind)42, "3f1c2a0e-6b1d-4c8e-9a3b-0d6f1e2a4b5c", "Odd")]
    public void Only_pins_that_lead_to_a_console_page_are_kept(PinKind kind, string target, string label)
    {
        using var data = new TempDirectory();
        var pins = new AdminPins(data.Path, NullLogger<AdminPins>.Instance);

        Assert.Equal(PinOutcome.Invalid, pins.Pin(AdminPins.KeyFor("S-1-5-21-1-2-3-1103")!, new AdminPin(kind, target, label)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("jane.doe")]
    [InlineData("S-1-5-21-1-2-3-1103/../../x")]
    public void Without_a_proper_sid_there_are_no_pins(string? sid) => Assert.Null(AdminPins.KeyFor(sid));

    [Fact]
    public void A_damaged_or_oversized_pins_file_counts_as_no_pins_and_bad_entries_are_dropped()
    {
        using var data = new TempDirectory();
        var key = AdminPins.KeyFor("S-1-5-21-1-2-3-1103")!;
        var folder = Directory.CreateDirectory(Path.Combine(data.Path, AdminPins.FolderName)).FullName;
        var file = Path.Combine(folder, $"{key}.json");

        File.WriteAllText(file, "{ not json");
        Assert.Empty(new AdminPins(data.Path, NullLogger<AdminPins>.Instance).List(key));

        File.WriteAllText(file, "[" + string.Join(',', Enumerable.Repeat("{\"kind\":\"user\",\"target\":\"3f1c2a0e-6b1d-4c8e-9a3b-0d6f1e2a4b5c\",\"label\":\"" + new string('x', 100) + "\"}", 700)) + "]");
        Assert.True(new FileInfo(file).Length > AdminPins.MaxFileBytes);
        Assert.Empty(new AdminPins(data.Path, NullLogger<AdminPins>.Instance).List(key));

        File.WriteAllText(file, """
            [
              { "kind": "user", "target": "javascript:alert(1)", "label": "Bad" },
              { "kind": "query", "target": "locked-out-users", "label": "Locked out" },
              { "kind": "query", "target": "locked-out-users", "label": "Again" }
            ]
            """);
        var kept = Assert.Single(new AdminPins(data.Path, NullLogger<AdminPins>.Instance).List(key));
        Assert.Equal("/admin/queries/run/locked-out-users", kept.Href);
    }

    [Fact]
    public async Task Every_pin_in_the_console_menu_can_be_unpinned_there_even_when_its_target_is_gone()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        var pins = portal.Factory.Services.GetRequiredService<AdminPins>();
        var key = AdminPins.KeyFor(FakeDirectory.Jordan.Sid)!;
        Assert.Equal(PinOutcome.Pinned, pins.Pin(key, new AdminPin(PinKind.User, Guid.NewGuid().ToString("D"), "Deleted user", "User")));
        Assert.Equal(PinOutcome.Pinned, pins.Pin(key, new AdminPin(PinKind.SavedQuery, Guid.NewGuid().ToString("D"), "Unshared query")));
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("aria-label=\"Unpin Deleted user\"", page, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Unpin Unshared query\"", page, StringComparison.Ordinal);
    }
}
