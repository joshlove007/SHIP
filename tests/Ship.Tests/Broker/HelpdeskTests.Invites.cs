using Ship.Channel;

namespace Ship.Tests.Broker;

public partial class HelpdeskTests
{
    private const string LinkStart = "https://passwords.example.test/set-password#";

    private static string Token(string link) => link[LinkStart.Length..];

    private async Task<string> InviteAsync(AdminUserDetails user)
    {
        var admin = await SignInAsync("jordan.langley");
        var response = await SendAsync(AdminInviteOperations.Create, new AdminUserRequest(admin, Id(user)));
        Assert.True(response.Success, response.ErrorMessage);
        var invite = response.PayloadAs<AdminInviteResult>()!;
        Assert.StartsWith(LinkStart, invite.Link, StringComparison.Ordinal);
        return Token(invite.Link);
    }

    private Task<BrokerResponse> UseAsync(string token) => SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

    private async Task<SignInResult> SignInResultAsync(string username)
    {
        var response = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, FakeDirectory.Password, TestBroker.PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SignInResult>()!;
    }

    [Fact]
    public async Task An_invite_sets_the_password_once_and_the_next_sign_in_sets_up_an_authenticator()
    {
        var before = await SignInResultAsync("ann.example");
        var token = await InviteAsync(FakeDirectory.Ann);

        var used = await UseAsync(token);
        var again = await UseAsync(token);
        var after = await SignInResultAsync("ann.example");

        Assert.Null(before.SecondFactor);
        Assert.True(used.Success, used.ErrorMessage);
        Assert.True(used.PayloadAs<HelpdeskLinkResetResult>()!.SetUpAuthenticator);
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, again.ErrorCode);
        Assert.True(after.SecondFactor?.SetupRequired);
        Assert.Contains($"reset {FakeDirectory.Ann.Summary.Id} by jordan.langley", _directory.AdminCalls);
    }

    [Fact]
    public async Task An_admins_reset_ends_an_invite_and_protected_accounts_get_none()
    {
        var token = await InviteAsync(FakeDirectory.Ann);
        var admin = await SignInAsync("jordan.langley");

        var reset = await SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(admin, Id(FakeDirectory.Ann), GoodPassword, false, false));
        var used = await UseAsync(token);
        var refused = await SendAsync(AdminInviteOperations.Create, new AdminUserRequest(admin, Id(FakeDirectory.ProtectedDana)));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, used.ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, refused.ErrorCode);
    }

    [Fact]
    public async Task The_helpdesk_can_show_a_link_only_where_it_may_see_a_password()
    {
        _policy["Helpdesk:AllowGeneratedPassword"] = "true";
        var session = await SignInAsync();
        await VerifyByCodeAsync(session, FakeDirectory.Ann);

        var shown = await ResetAsync(session, FakeDirectory.Ann, HelpdeskResetMode.Shown, mustChange: false);
        var link = shown.PayloadAs<HelpdeskResetResult>()?.Link;

        Assert.True(shown.Success, shown.ErrorMessage);
        Assert.True((await UseAsync(Token(link!))).Success);
    }

    [Fact]
    public async Task The_helpdesk_cannot_show_a_link_when_it_may_not_see_passwords()
    {
        _policy["Helpdesk:AllowGeneratedPassword"] = "false";
        var session = await SignInAsync();
        await VerifyByCodeAsync(session, FakeDirectory.Ann);

        var shown = await ResetAsync(session, FakeDirectory.Ann, HelpdeskResetMode.Shown, mustChange: false);

        Assert.Equal(HelpdeskErrorCodes.ActionOff, shown.ErrorCode);
    }
}
