using System.Security.Claims;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Components.Admin;

namespace Ship.Tests.Hosting;

public sealed class WizardDraftsTests
{
    private sealed record Draft(string Name, List<string> Groups);

    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-12-30T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

    private static ClaimsPrincipal Admin(string? sid) =>
        new(new ClaimsIdentity(sid is null ? [] : [new Claim(ClaimTypes.PrimarySid, sid)], "test"));

    [Fact]
    public void A_draft_comes_back_once_for_the_same_admin_and_page()
    {
        var drafts = new WizardDrafts(_time);
        drafts.Save(Admin("S-1-5-21-1"), "/admin/new/user?in=1", new Draft("Ann", ["Staff"]));

        var back = drafts.Take<Draft>(Admin("S-1-5-21-1"), "/admin/new/user?in=1");

        Assert.Equal("Ann", back?.Name);
        Assert.Equal(["Staff"], back?.Groups);
        Assert.Null(drafts.Take<Draft>(Admin("S-1-5-21-1"), "/admin/new/user?in=1"));
    }

    [Fact]
    public void A_draft_is_not_given_to_another_admin_or_another_page()
    {
        var drafts = new WizardDrafts(_time);
        drafts.Save(Admin("S-1-5-21-1"), "/admin/new/user", new Draft("Ann", []));

        Assert.Null(drafts.Take<Draft>(Admin("S-1-5-21-2"), "/admin/new/user"));
        Assert.Null(drafts.Take<Draft>(Admin("S-1-5-21-1"), "/admin/new/group"));
        Assert.NotNull(drafts.Take<Draft>(Admin("S-1-5-21-1"), "/admin/new/user"));
    }

    [Fact]
    public void A_draft_expires_and_nothing_is_kept_without_an_account()
    {
        var drafts = new WizardDrafts(_time);
        drafts.Save(Admin("S-1-5-21-1"), "/p", new Draft("Ann", []));
        drafts.Save(Admin(null), "/p", new Draft("Nobody", []));
        _time.Advance(WizardDrafts.Lifetime + TimeSpan.FromSeconds(1));

        Assert.Null(drafts.Take<Draft>(Admin("S-1-5-21-1"), "/p"));
        Assert.Null(drafts.Take<Draft>(Admin(null), "/p"));
    }
}
