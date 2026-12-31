using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Embedding;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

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
