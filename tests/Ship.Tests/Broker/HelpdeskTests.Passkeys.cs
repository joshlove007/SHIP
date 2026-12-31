using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Notifications;
using Ship.Channel;
using Ship.WebAuthn;

namespace Ship.Tests.Broker;

public partial class HelpdeskTests
{
    private static readonly Passkey AnyPasskey = new(
        "AQID", [1, 2, 3], 0, false, false, PasskeyAttestation.None, Guid.Empty, [], "Old phone", "id.example.com", DateTimeOffset.UnixEpoch);

    private async Task<IPasskeyStore> GiveAsync(Guid user)
    {
        _ = Broker;
        var store = _services!.GetRequiredService<IPasskeyStore>();
        await store.WriteAsync(user, [AnyPasskey], TestContext.Current.CancellationToken);
        return store;
    }

    [Fact]
    public async Task The_helpdesk_removes_passkeys_after_a_check_and_only_where_AD_lets_them_change_the_user()
    {
        var sid = FakeDirectory.Ann.Summary.Sid;
        var ann = FakeDirectory.Ann.Summary.Id;
        var secret = Authenticators.NewSecret();
        _authenticators.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, _time.GetUtcNow(), [], OtpFormat.Ship), sid, _authenticatorKey.Value.Span);
        var store = await GiveAsync(ann);
        var kim = await SignInAsync();
        Task<BrokerResponse> RemoveAsync() => SendAsync(HelpdeskOperations.RemovePasskeys, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        var unchecked_ = await RemoveAsync();
        Assert.False(unchecked_.Success);
        Assert.Single(await store.ReadAsync(ann, TestContext.Current.CancellationToken));

        Assert.True((await SendAsync(HelpdeskOperations.CheckAuthenticator,
            new HelpdeskCodeRequest(kim, Id(FakeDirectory.Ann), Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()))))).Success);
        _directory.Object(ann).DenyWrite.Add(HelpdeskFileSecrets.Marker);
        Assert.Equal(AdminErrorCodes.AccessDenied, (await RemoveAsync()).ErrorCode);
        Assert.Single(await store.ReadAsync(ann, TestContext.Current.CancellationToken));

        _directory.Object(ann).DenyWrite.Clear();
        var removed = await RemoveAsync();

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Empty(await store.ReadAsync(ann, TestContext.Current.CancellationToken));
        Assert.Contains(QueuedNotices(), notice => notice.Kind == SecurityEvent.PasskeyRemoved);
    }

    [Fact]
    public async Task An_admin_removes_someones_passkeys_with_a_recent_sign_in()
    {
        _policy["Admin:ConfirmAccountChanges"] = "EveryTime";
        var ann = FakeDirectory.Ann.Summary.Id;
        var store = await GiveAsync(ann);
        var admin = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromHours(1));

        var stale = await SendAsync(AdminOperations.RemovePasskeys, new AdminUserRequest(admin, ann.ToString("D")));
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Single(await store.ReadAsync(ann, TestContext.Current.CancellationToken));

        admin = await Broker.SignInAsync(_time);
        var removed = await SendAsync(AdminOperations.RemovePasskeys, new AdminUserRequest(admin, ann.ToString("D")));

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.False(removed.PayloadAs<AdminUserDetails>()!.HasPasskeys);
        Assert.Empty(await store.ReadAsync(ann, TestContext.Current.CancellationToken));
        Assert.Contains(QueuedNotices(), notice => notice.Kind == SecurityEvent.PasskeyRemoved);
    }

    [Fact]
    public async Task Offboarding_removes_passkeys()
    {
        var ann = FakeDirectory.Ann.Summary.Id;
        var store = await GiveAsync(ann);
        var admin = await Broker.SignInAsync(_time);

        var done = await SendAsync(AdminOffboardOperations.Apply, new AdminOffboardRequest(admin, ann.ToString("D"), RemoveGroups: false));

        Assert.True(done.Success, done.ErrorMessage);
        Assert.Contains(done.PayloadAs<AdminOffboardResult>()!.Steps, step => step is { Step: AdminOffboardSteps.Passkeys, Done: true });
        Assert.Empty(await store.ReadAsync(ann, TestContext.Current.CancellationToken));
    }
}
