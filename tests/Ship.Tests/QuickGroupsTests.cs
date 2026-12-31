using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Apps;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>Making a group in one step, and the six groups Home mode suggests for HomePort's levels.</summary>
public class QuickGroupsTests
{
    private const string AdminSession = "portal-session-quick-groups-0123";

    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Fact]
    public void The_suggested_groups_line_up_with_HomePorts_levels_by_name()
    {
        Assert.Equal(["HomePort Admins", "HomePort Co-Admins", "HomePort Super Users", "HomePort Power Users", "HomePort Users", "HomePort Guests"], HomeGroups.Standard.Select(group => group.Name));
        Assert.Equal(["Admin", "Co-Admin", "Super User", "Power User", "User", "Guest"], HomeGroups.Standard.Select(group => group.Level));
        Assert.All(HomeGroups.Standard, group => Assert.Null(QuickGroups.NameProblem(group.Name)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("  ")]
    [InlineData("two\nlines")]
    public void A_group_needs_a_plain_one_line_name(string? name) => Assert.NotNull(QuickGroups.NameProblem(name));

    [Fact]
    public void A_group_name_is_at_most_64_characters()
    {
        Assert.Null(QuickGroups.NameProblem(new string('a', 64)));
        Assert.NotNull(QuickGroups.NameProblem(new string('a', 65)));
    }

    [Theory]
    [InlineData("Family", "Family")]
    [InlineData("Media: Movies", "Media- Movies")]
    [InlineData("  Friends & Family  ", "Friends & Family")]
    [InlineData("a/b\\c[d]e", "a-b-c-d-e")]
    [InlineData("ends.", "ends")]
    public void The_pre_Windows_2000_name_loses_the_characters_Windows_refuses(string name, string expected) =>
        Assert.Equal(expected, QuickGroups.SamName(name));

    [Fact]
    public async Task A_quick_group_is_a_global_security_group_and_the_HomePort_groups_are_made_once()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        var ct = TestContext.Current.CancellationToken;
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<QuickGroups>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));

        var before = await groups.HomeGroupsAsync(principal, ct);
        var quick = await groups.CreateAsync(principal, "  Movie Night  ", "Who may use the projector", ct);
        var duplicate = await groups.CreateAsync(principal, "Movie Night", null, ct);
        var bad = await groups.CreateAsync(principal, " ", null, ct);
        var first = await groups.CreateHomeGroupsAsync(principal, ct);
        var second = await groups.CreateHomeGroupsAsync(principal, ct);
        var after = await groups.HomeGroupsAsync(principal, ct);

        Assert.All(before.Value!, status => Assert.Null(status.Existing));
        Assert.True(quick.Succeeded, $"{quick.ErrorCode}: {quick.ErrorMessage}");
        Assert.True(quick.Created);
        Assert.Equal("Movie Night", quick.Group!.Name);
        Assert.Equal(AdminObjectKind.Group, quick.Group.Kind);
        // The domain has a top-level Groups OU, so that's where quick groups go (not the Users container).
        Assert.Contains(portal.Directory.ObjectDistinguishedNames(), dn => dn.StartsWith("CN=Movie Night,OU=Groups,", StringComparison.Ordinal));
        Assert.False(duplicate.Succeeded);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, duplicate.ErrorCode);
        Assert.False(bad.Succeeded);
        Assert.Equal(AdminCreateErrorCodes.InvalidFields, bad.ErrorCode);
        Assert.Equal(6, first.Count);
        Assert.All(first, outcome => Assert.True(outcome.Created));
        Assert.Equal(6, second.Count);
        Assert.All(second, outcome => Assert.False(outcome.Created));
        Assert.All(second, outcome => Assert.True(outcome.Succeeded));
        Assert.All(after.Value!, status => Assert.NotNull(status.Existing));
    }

    private static AdminObjectSummary Item(AdminObjectKind kind, string name) =>
        new(Guid.NewGuid(), kind, name, $"{(kind == AdminObjectKind.OrganizationalUnit ? "OU" : "CN")}={name},DC=example,DC=test", "example.test");

    [Fact]
    public void A_quick_group_goes_in_the_Groups_OU_when_there_is_one_else_the_Users_container_else_the_top()
    {
        var root = Item(AdminObjectKind.Domain, "example.test");
        var groups = Item(AdminObjectKind.OrganizationalUnit, "Groups");
        var users = Item(AdminObjectKind.Container, "Users");

        Assert.Same(groups, QuickGroups.ParentFor([groups], [users], root));
        Assert.Same(groups, QuickGroups.ParentFor([Item(AdminObjectKind.OrganizationalUnit, "Groups and more"), groups], [], root));
        Assert.Same(users, QuickGroups.ParentFor([], [users], root));
        // Something that merely contains the word isn't it, and neither is a container (or another kind) of that name.
        Assert.Same(users, QuickGroups.ParentFor([Item(AdminObjectKind.OrganizationalUnit, "Groups and more"), Item(AdminObjectKind.Container, "Groups")], [users], root));
        Assert.Same(root, QuickGroups.ParentFor([], [Item(AdminObjectKind.OrganizationalUnit, "Users")], root));
    }

    [Theory]
    [InlineData(AdminErrorCodes.NotAdmin, true)]
    [InlineData(AdminErrorCodes.ObjectsUnavailable, true)]
    [InlineData(AdminErrorCodes.ReauthenticationRequired, false)]
    public void The_HomePort_table_is_left_out_where_it_could_only_fail(string errorCode, bool hidden) =>
        Assert.Equal(hidden, Ship.Portal.Components.Admin.HomeGroupsCard.Hides(errorCode));

    [Fact]
    public async Task The_groups_page_has_the_quick_form_and_the_HomePort_table_is_with_the_portal_settings()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var modes = portal.Factory.Services.GetRequiredService<ShipModeStore>();

        var company = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/groups", UriKind.Relative), ct));
        modes.Save(new ModeChoice(ShipMode.Home));
        var home = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin/groups", UriKind.Relative), ct));

        Assert.Contains("Quick group", company, StringComparison.Ordinal);
        Assert.DoesNotContain("Groups for HomePort", company, StringComparison.Ordinal);
        Assert.Contains("Quick group", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Groups for HomePort", home, StringComparison.Ordinal);
    }
}
