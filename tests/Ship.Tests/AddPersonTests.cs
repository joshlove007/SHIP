using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Embedding;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;
using Page = Ship.Portal.Components.Pages.Admin.AddPerson;

namespace Ship.Tests;

/// <summary>Home mode's one-screen "Add a person": where SHIP puts people, what it suggests, and which pages offer it.</summary>
public class AddPersonTests
{
    private static readonly AdminObjectSummary Root = Place(AdminObjectKind.Domain, "example.test", "DC=example,DC=test");
    private static readonly AdminObjectSummary People = Place(AdminObjectKind.OrganizationalUnit, "People", "OU=People,DC=example,DC=test");
    private static readonly AdminObjectSummary Users = Place(AdminObjectKind.Container, "Users", "CN=Users,DC=example,DC=test");

    private static AdminObjectSummary Place(AdminObjectKind kind, string name, string dn) => new(Guid.NewGuid(), kind, name, dn, "example.test");

    [Fact]
    public void Grown_ups_go_in_the_People_OU_then_the_Users_container_and_never_among_the_kids()
    {
        Assert.Same(People, PersonSetup.AdultPlace([People], [Users], Root, []));
        Assert.Same(Users, PersonSetup.AdultPlace([], [Users], Root, []));
        Assert.Same(Root, PersonSetup.AdultPlace([], [], Root, []));
        // Parents act on what's in a kids' OU, so a People OU listed there (or inside one) is passed over.
        Assert.Same(Users, PersonSetup.AdultPlace([People], [Users], Root, [People]));
        Assert.Null(PersonSetup.AdultPlace([People], [Users], Root, [Root]));
    }

    [Theory]
    [InlineData("FirstDotLast", "Emma", "Langley", "emma.langley")]
    [InlineData(null, "Emma", "Langley", "emma.langley")]
    [InlineData("First", "Emma", "Langley", "emma")]
    [InlineData("FirstLast", "Emma", "Langley", "emmalangley")]
    [InlineData(null, "Emma", "", "emma")]
    [InlineData(null, "", "Langley", "langley")]
    public void Usernames_follow_the_family_settings(string? scheme, string first, string last, string expected) =>
        Assert.Equal(expected, PersonSetup.SuggestUsername(scheme, first, last));

    [Theory]
    [InlineData("Søren", "soren")]
    [InlineData("Łukasz", "lukasz")]
    [InlineData("Straße", "strasse")]
    [InlineData("Ælfred", "aelfred")]
    [InlineData("Đorđe", "dorde")]
    [InlineData("Þóra", "thora")]
    [InlineData("José", "jose")]
    public void Letters_without_an_accent_to_drop_are_spelled_out(string first, string expected) =>
        Assert.Equal(expected, PersonSetup.SuggestUsername("First", first, null));

    [Theory]
    [InlineData("jo(e)")]
    [InlineData(".jo")]
    [InlineData("jo.")]
    [InlineData("jo smith")]
    [InlineData("jo@home")]
    public void A_username_that_breaks_the_rules_says_so_instead_of_taken(string username) =>
        Assert.StartsWith("Use letters", Page.UsernameRule(username), StringComparison.Ordinal);

    [Fact]
    public void A_full_name_over_the_limit_says_so_instead_of_already_used()
    {
        Assert.Null(Page.UsernameRule("jo.smith-2"));
        Assert.Null(Page.NameProblem(new string('a', 64)));
        Assert.Contains("at most 64 characters", Page.NameProblem(new string('a', 65)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Nobody_can_be_added_while_the_family_settings_cant_be_read()
    {
        var policy = new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["Family:Enabled"] = "true",
            ["Family:KidOus:0"] = FakeDirectory.KidsOu,
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));
        portal.Directory.FailCleanupSearches = true;

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/users/new", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("Try again", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Is this a child?", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Add person<", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("unrelated")]
    [InlineData("in the admin group")]
    [InlineData("two groups down")]
    public async Task The_household_group_isnt_joined_when_it_gives_admin_rights(string nesting)
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        var household = portal.Directory.Object(portal.Directory.AddGroup(970, "HomePort Users"));
        var admins = portal.Directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        if (nesting == "in the admin group")
        {
            admins.Add(household.DistinguishedName);
        }
        else if (nesting == "two groups down")
        {
            admins.Add(portal.Directory.Object(portal.Directory.AddGroup(971, "Grown-ups", household.DistinguishedName)).DistinguishedName);
        }

        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/users/new", UriKind.Relative), TestContext.Current.CancellationToken));

        var safe = nesting == "unrelated";
        Assert.Equal(safe, page.Contains("They'll join HomePort Users", StringComparison.Ordinal));
        Assert.Equal(!safe, page.Contains("it gives admin rights", StringComparison.Ordinal));
    }

    [Fact]
    public void A_numbered_username_still_fits()
    {
        Assert.Equal("ann.example2", PersonSetup.Numbered("ann.example", 2));
        Assert.Equal("abcdefghijklmnopqrs2", PersonSetup.Numbered("abcdefghijklmnopqrst", 2));
    }

    [Fact]
    public void A_frame_treats_Add_a_person_like_every_page_that_sets_someones_password()
    {
        Assert.Equal(FramePaths.ClassOf("/admin/new/user"), FramePaths.ClassOf("/admin/users/new"));
        Assert.True(FramePaths.RefusesHostNavigation("/Admin/Users/New", accountPages: true));
    }

    [Fact]
    public async Task Only_home_mode_offers_Add_a_person()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        async Task<(HttpStatusCode Status, string? Location, string Html)> GetAsync(string path)
        {
            using var response = await browser.GetAsync(new Uri(path, UriKind.Relative), ct);
            return (response.StatusCode, response.Headers.Location?.ToString(), WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(ct)));
        }

        var companyList = await GetAsync("/admin/users");
        Assert.Contains("href=\"/admin/new/user\"", companyList.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("Add a person", companyList.Html, StringComparison.Ordinal);
        var companyPage = await GetAsync("/admin/users/new");
        Assert.EndsWith("/admin/new/user", companyPage.Location, StringComparison.Ordinal);

        portal.Factory.Services.GetRequiredService<ShipModeStore>().Save(new ModeChoice(ShipMode.Home));

        var list = await GetAsync("/admin/users");
        Assert.Contains("href=\"/admin/users/new\"", list.Html, StringComparison.Ordinal);
        var page = await GetAsync("/admin/users/new");
        Assert.Equal(HttpStatusCode.OK, page.Status);
        Assert.Contains("Is this a child?", page.Html, StringComparison.Ordinal);
        // Family accounts are off here, and no directory words are asked for.
        Assert.Contains("turn on family accounts", page.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("OU or container", page.Html, StringComparison.Ordinal);
        Assert.EndsWith("/admin/users/new", (await GetAsync("/admin/new/user")).Location, StringComparison.Ordinal);
        // New in an OU already says where, so it's still the wizard.
        var inOu = await GetAsync($"/admin/new/user?in={Guid.NewGuid():D}");
        Assert.Equal(HttpStatusCode.OK, inOu.Status);
    }
}
