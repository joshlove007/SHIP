using Ship.Channel;
using Ship.Portal.Components.Pages.Admin;

namespace Ship.Tests.Hosting;

public sealed class CopyUserDraftTests
{
    private static CopyUser.CopyField[] Fields() =>
    [
        new(new AdminCopyValue("department", "Department", [new AdminAttributeValue("Sales")])),
        new(new AdminCopyValue("manager", "Manager", [new AdminAttributeValue("Ann", Guid.NewGuid())], IsLink: true)),
    ];

    [Fact]
    public void An_unticked_link_field_stays_unticked_after_signing_in_again()
    {
        var before = Fields();
        before[0].Texts[0] = "Support";
        before[1].Included = false;
        var kept = CopyUser.KeepFields(before);

        var after = Fields();
        CopyUser.RestoreFields(after, kept);

        Assert.True(after[0].Included);
        Assert.Equal(["Support"], after[0].Texts);
        Assert.False(after[1].Included);
        Assert.Equal(["Ann"], after[1].Texts);
    }
}
