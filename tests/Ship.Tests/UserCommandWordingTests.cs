using Ship.Portal.Components.Admin;

namespace Ship.Tests;

/// <summary>
/// Inside a home portal's user editor SHIP's Disable sits beside the portal's own block, so it says it's about the directory
/// account.
/// </summary>
public class UserCommandWordingTests
{
    [Fact]
    public void Docked_the_confirmation_names_the_directory_account()
    {
        var disable = AdminPageBase.UserCommandPrompt("Ann Example", AdminUserCommand.Disable, everywhere: true);
        var enable = AdminPageBase.UserCommandPrompt("Ann Example", AdminUserCommand.Enable, everywhere: true);

        Assert.Equal("Disable directory account (everywhere)?", disable.Title);
        Assert.Equal("Disable directory account", disable.Yes);
        Assert.Equal("Enable directory account?", enable.Title);
        Assert.Equal("Enable directory account", enable.Yes);
    }

    [Fact]
    public void On_SHIPs_own_pages_the_wording_is_as_before() =>
        Assert.Equal("Disable account?", AdminPageBase.UserCommandPrompt("Ann Example", AdminUserCommand.Disable, everywhere: false).Title);
}
