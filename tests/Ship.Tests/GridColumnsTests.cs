using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Portal.Preferences;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class GridColumnsTests
{
    private static ClaimsPrincipal Principal(string sid) => new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid)], "test"));

    [Fact]
    public void A_column_choice_is_each_persons_own_and_only_for_columns_that_exist()
    {
        var folder = Directory.CreateTempSubdirectory("ship-columns-").FullName;
        try
        {
            var columns = new GridColumns(folder, NullLogger<GridColumns>.Instance);
            var jordan = Principal(FakeDirectory.Jordan.Sid);

            columns.Set(jordan, GridLists.Users, "email", shown: false);
            columns.Set(jordan, GridLists.Groups, "type", shown: false);
            columns.Set(jordan, GridLists.Users, "name", shown: false);
            columns.Set(jordan, "anything", "email", shown: false);

            // Read again, as another browser or a restart would.
            var again = new GridColumns(folder, NullLogger<GridColumns>.Instance);
            Assert.Equal(["email"], again.Hidden(jordan, GridLists.Users));
            Assert.Equal(["type"], again.Hidden(jordan, GridLists.Groups));
            Assert.Empty(again.Hidden(Principal("S-1-5-21-1-2-3-4999"), GridLists.Users));

            again.Set(jordan, GridLists.Users, "email", shown: true);
            Assert.Empty(again.Hidden(jordan, GridLists.Users));
            Assert.Equal(["type"], again.Hidden(jordan, GridLists.Groups));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task People_and_groups_leave_out_the_columns_a_person_turned_off()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPortalTests.AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        async Task<string> GetAsync(string path) => WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), ct));

        var before = await GetAsync("/admin/users");
        var columns = portal.Factory.Services.GetRequiredService<GridColumns>();
        columns.Set(Principal(FakeDirectory.Jordan.Sid), GridLists.Users, "email", shown: false);
        columns.Set(Principal(FakeDirectory.Jordan.Sid), GridLists.Groups, "type", shown: false);
        var users = await GetAsync("/admin/users");
        var groups = await GetAsync("/admin/groups");

        Assert.Contains("data-label=\"Email\"", before, StringComparison.Ordinal);
        Assert.DoesNotContain("data-label=\"Email\"", users, StringComparison.Ordinal);
        Assert.Contains("data-label=\"Username\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("data-label=\"Type\"", groups, StringComparison.Ordinal);
        Assert.Matches("Page 1: \\d+ groups?\\.|>\\d+ groups?\\.", groups);
    }
}
