using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Notifications;
using Ship.Channel;
using Ship.Tests.Broker;
using Ship.WebAuthn;

namespace Ship.Tests.Passkeys;

/// <summary>Admins removing someone's passkeys from their page, and offboarding doing it too.</summary>
public sealed class PasskeyResetTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly InMemoryPasskeyStore _store = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Admin:ConfirmAccountChanges"] = "EveryTime",
        ["Passkeys:Enabled"] = "true",
        ["Passkeys:SiteAddress"] = "https://id.example.com",
    };
    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;

    private static readonly Guid Ann = FakeDirectory.Ann.Summary.Id;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, policy: _policy, logs: _logs, services: services => services.AddSingleton<IPasskeyStore>(_store), built: provider => _services = provider);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    internal static Passkey Example(string name, DateTimeOffset at) =>
        new(Guid.NewGuid().ToString("N"), [1, 2, 3], 0, true, true, PasskeyAttestation.None, Guid.Empty, [], name, "id.example.com", at);

    private List<SecurityNotice> QueuedNotices()
    {
        var queue = _services!.GetRequiredService<NotificationOutbox>();
        var notices = new List<SecurityNotice>();
        while (queue.Reader.TryRead(out var notice))
        {
            notices.Add(notice);
        }

        return notices;
    }

    [Fact]
    public async Task Admins_see_how_many_passkeys_someone_has_and_remove_them_with_a_recent_sign_in()
    {
        await _store.WriteAsync(Ann, [Example("Phone", _time.GetUtcNow()), Example("Key", _time.GetUtcNow())], CancellationToken.None);
        var admin = await Broker.SignInAsync(_time);
        var request = new AdminUserRequest(admin, Ann.ToString("D"));

        Assert.Equal(2, (await SendAsync(AdminOperations.GetUser, request)).PayloadAs<AdminUserDetails>()!.PasskeyCount);

        _time.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SendAsync(AdminOperations.RemovePasskeys, request)).ErrorCode);
        Assert.Equal(2, (await _store.ReadAsync(Ann, CancellationToken.None)).Count);

        admin = await Broker.SignInAsync(_time);
        var removed = await SendAsync(AdminOperations.RemovePasskeys, request with { Session = admin });

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(0, removed.PayloadAs<AdminUserDetails>()!.PasskeyCount);
        Assert.Empty(await _store.ReadAsync(Ann, CancellationToken.None));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7804 && record.Message.Contains("ann.example", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("remove passkeys", StringComparison.Ordinal));
        var notice = Assert.Single(QueuedNotices(), notice => notice.Kind == SecurityEvent.PasskeysReset);
        Assert.Equal((FakeDirectory.Ann.Summary.Sid, false), (notice.Sid, notice.ByHelpdesk));
        Assert.NotNull(notice.Admin);

        // Nothing left is the state asked for: no second notice, no second removal event.
        Assert.True((await SendAsync(AdminOperations.RemovePasskeys, request with { Session = admin })).Success);
        Assert.DoesNotContain(QueuedNotices(), notice => notice.Kind == SecurityEvent.PasskeysReset);
    }

    [Fact]
    public async Task With_passkeys_off_stored_ones_are_still_counted_and_removed()
    {
        _policy["Passkeys:Enabled"] = "false";
        await _store.WriteAsync(Ann, [Example("Phone", _time.GetUtcNow())], CancellationToken.None);
        var admin = await Broker.SignInAsync(_time);
        var request = new AdminUserRequest(admin, Ann.ToString("D"));

        Assert.Equal(1, (await SendAsync(AdminOperations.GetUser, request)).PayloadAs<AdminUserDetails>()!.PasskeyCount);
        Assert.True((await SendAsync(AdminOperations.RemovePasskeys, request)).Success);
        Assert.Empty(await _store.ReadAsync(Ann, CancellationToken.None));
    }

    [Fact]
    public async Task A_file_that_cant_be_read_shows_as_minus_one_and_removing_clears_it()
    {
        var broken = new BrokenPasskeyStore();
        var broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services => services.AddSingleton<IPasskeyStore>(broken));
        var admin = await broker.SignInAsync(_time);
        var request = new AdminUserRequest(admin, Ann.ToString("D"));

        Assert.Equal(-1, (await broker.SendAsync(_time, AdminOperations.GetUser, request)).PayloadAs<AdminUserDetails>()!.PasskeyCount);
        var removed = await broker.SendAsync(_time, AdminOperations.RemovePasskeys, request);

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(0, removed.PayloadAs<AdminUserDetails>()!.PasskeyCount);
    }

    private sealed class BrokenPasskeyStore : IPasskeyStore
    {
        private bool _broken = true;

        public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) =>
            _broken ? throw new InvalidDataException("The stored passkeys can't be read.") : Task.FromResult<IReadOnlyList<Passkey>>([]);

        public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
        {
            _broken = false;
            return Task.CompletedTask;
        }

        public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken) => Task.FromResult(false);

        public Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken)
        {
            _broken = false;
            return Task.FromResult<IReadOnlyList<Passkey>>([passkey]);
        }

        public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, string credentialId, byte[] publicKey, CancellationToken cancellationToken) =>
            _broken ? throw new InvalidDataException("The stored passkeys can't be read.") : Task.FromResult<IReadOnlyList<Passkey>>([]);

        public Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken) => Task.FromResult(false);
    }

    [Fact]
    public async Task Offboarding_removes_the_passkeys_and_says_so_first()
    {
        await _store.WriteAsync(Ann, [Example("Phone", _time.GetUtcNow())], CancellationToken.None);
        var admin = await Broker.SignInAsync(_time);

        var preview = (await SendAsync(AdminOffboardOperations.Preview, new AdminUserRequest(admin, Ann.ToString("D")))).PayloadAs<AdminOffboardPreview>()!;
        var done = (await SendAsync(AdminOffboardOperations.Apply, new AdminOffboardRequest(admin, Ann.ToString("D"), RemoveGroups: false)))
            .PayloadAs<AdminOffboardResult>()!;

        Assert.True(preview.RemovesPasskeys);
        Assert.True(Assert.Single(done.Steps, step => step.Step == AdminOffboardSteps.Passkeys).Done);
        Assert.Empty(await _store.ReadAsync(Ann, CancellationToken.None));
    }

    [Fact]
    public void The_helpdesk_removes_passkeys_where_it_may_reset_authenticators_and_by_the_same_check()
    {
        var policy = new HelpdeskPolicy { ResetAuthenticatorVerification = HelpdeskVerificationRule.AnyMethod };

        Assert.True(policy.Allows(HelpdeskAction.RemovePasskeys));
        Assert.Equal(HelpdeskVerificationRule.AnyMethod, policy.RuleFor(HelpdeskAction.RemovePasskeys));

        policy.AllowResetAuthenticator = false;
        Assert.False(policy.Allows(HelpdeskAction.RemovePasskeys));

        // One setting, so one error for it, not one per action that uses it.
        policy.ResetAuthenticatorVerification = HelpdeskVerificationRule.NotNeeded;
        var errors = policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)).ToList();
        Assert.Single(errors, error => error.MemberNames.Contains(nameof(HelpdeskPolicy.ResetAuthenticatorVerification)));
    }
}
