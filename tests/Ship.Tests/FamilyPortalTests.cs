using System.Net;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class FamilyPortalTests
{
    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Family:Enabled"] = "true",
        ["Family:KidOus:0"] = FakeDirectory.KidsOu,
        ["Family:ParentsCanManage"] = "true",
        ["Family:TimeZone"] = "UTC",
    };

    [Fact]
    public async Task Parents_find_My_family_on_Home_with_only_their_own_kids()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        portal.Directory.AddOu(FakeDirectory.KidsOu);
        var pam = portal.Directory.Add("1600", "pam.parent", null);
        var olly = portal.Directory.Add("1601", "olly.other", null);
        portal.Directory.Add("1602", "sam.someone", null);
        portal.Directory.AddKid(1, "Emma Parent", "emma", pam.DistinguishedName);
        portal.Directory.AddKid(2, "Cousin Other", "cousin", olly.DistinguishedName);
        // Hours set in ADUC, not by SHIP: not "any time".
        var limited = portal.Directory.AddKid(3, "Lily Parent", "lily", pam.DistinguishedName).Id;
        portal.Directory.Object(limited).Values["logonHours"] = [new string('F', 40) + "00"];
        var ct = TestContext.Current.CancellationToken;

        var parent = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(parent, "pam.parent", FakeDirectory.Password)).Dispose();
        var home = await parent.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        var family = WebUtility.HtmlDecode(await parent.GetStringAsync(new Uri("/family", UriKind.Relative), ct));

        Assert.Contains("href=\"/family\"", home, StringComparison.Ordinal);
        Assert.Contains("Emma Parent", family, StringComparison.Ordinal);
        Assert.Contains("Username: emma", family, StringComparison.Ordinal);
        Assert.DoesNotContain("Cousin Other", family, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(family, "Any time"));
        Assert.Contains("Limited by hours an administrator set outside SHIP", family, StringComparison.Ordinal);

        var someone = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(someone, "sam.someone", FakeDirectory.Password)).Dispose();
        Assert.DoesNotContain("href=\"/family\"", await someone.GetStringAsync(new Uri("/", UriKind.Relative), ct), StringComparison.Ordinal);
        Assert.Contains("No kids to show", WebUtility.HtmlDecode(await someone.GetStringAsync(new Uri("/family", UriKind.Relative), ct)), StringComparison.Ordinal);
    }
}
