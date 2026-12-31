using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Notifications;
using Ship.Channel;
using Ship.Tests.Passkeys;
using Ship.WebAuthn;

namespace Ship.Tests.Broker;

public partial class HelpdeskTests
{
    private async Task<IPasskeyStore> WithPasskeysAsync(Guid user, int count)
    {
        _policy["Passkeys:Enabled"] = "true";
        _policy["Passkeys:SiteAddress"] = "https://id.example.com";
        _ = Broker;
        var store = _services!.GetRequiredService<IPasskeyStore>();
        await store.WriteAsync(user, [.. Enumerable.Range(1, count).Select(i => PasskeyResetTests.Example($"Key {i}", _time.GetUtcNow()))], CancellationToken.None);
        return store;
    }

    [Fact]
    public async Task The_helpdesk_removes_passkeys_only_after_checking_the_caller_and_the_owner_is_told()
    {
        var ann = FakeDirectory.Ann.Summary.Id;
        var store = await WithPasskeysAsync(ann, 2);
        var kim = await SignInAsync();
        Task<BrokerResponse> RemoveAsync() => SendAsync(HelpdeskOperations.RemovePasskeys, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        var card = (await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!;
        Assert.Equal(2, card.PasskeyCount);
        Assert.True(Assert.Single(card.Actions, state => state.Action == HelpdeskAction.RemovePasskeys).Allowed);
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await RemoveAsync()).ErrorCode);
        Assert.Equal(2, (await store.ReadAsync(ann, CancellationToken.None)).Count);

        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        var removed = await RemoveAsync();

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(0, removed.PayloadAs<HelpdeskUserCard>()!.PasskeyCount);
        Assert.Empty(await store.ReadAsync(ann, CancellationToken.None));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7805);
        var notice = Assert.Single(QueuedNotices(), notice => notice.Kind == SecurityEvent.PasskeysReset);
        Assert.True(notice.ByHelpdesk);
        Assert.Equal(_kim.DisplayName, notice.Admin);
    }

    [Fact]
    public async Task Passkeys_are_only_removed_where_AD_lets_the_helpdesk_user_write_pwdLastSet()
    {
        var ann = FakeDirectory.Ann.Summary.Id;
        var store = await WithPasskeysAsync(ann, 1);
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Task<BrokerResponse> RemoveAsync() => SendAsync(HelpdeskOperations.RemovePasskeys, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        _directory.Object(ann).DenyWrite.Add(HelpdeskFileSecrets.Marker);
        var denied = await RemoveAsync();
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Contains("passkeys", denied.ErrorMessage, StringComparison.Ordinal);
        Assert.Single(await store.ReadAsync(ann, CancellationToken.None));

        _directory.Object(ann).DenyWrite.Clear();
        Assert.True((await RemoveAsync()).Success);
        Assert.Empty(await store.ReadAsync(ann, CancellationToken.None));
    }

    [Fact]
    public async Task Without_authenticator_resets_the_helpdesk_cant_remove_passkeys_either()
    {
        _policy["Helpdesk:AllowResetAuthenticator"] = "false";
        var ann = FakeDirectory.Ann.Summary.Id;
        var store = await WithPasskeysAsync(ann, 1);
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        var refused = await SendAsync(HelpdeskOperations.RemovePasskeys, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        Assert.Equal(HelpdeskErrorCodes.ActionOff, refused.ErrorCode);
        Assert.Single(await store.ReadAsync(ann, CancellationToken.None));
    }
}
