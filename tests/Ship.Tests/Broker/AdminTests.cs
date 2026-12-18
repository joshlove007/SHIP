using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminConsoleTests
{
    private const string PortalSession = "portal-session-0123456789";
    private const string NewPassword = "Sup3r-Secret-Pass!";

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _log = new();
    private IBrokerRequestHandler _handler;

    public AdminConsoleTests() => _handler = CreateBroker();

    private IBrokerRequestHandler CreateBroker(params (string Key, string Value)[] policy)
    {
        var settings = new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup };
        foreach (var (key, value) in policy)
        {
            settings[key] = value;
        }

        return TestBroker.Create(_directory, _time, policy: settings, services: services =>
        {
            services.AddSingleton<ILoggerFactory>(new LoggerFactory([new FakeLoggerProvider(_log)]));
            services.AddSingleton(typeof(ILogger<>), typeof(Logger<>));
        });
    }

    private Task<BrokerResponse> SendAsync(string operation, object payload)
    {
        var now = _time.GetUtcNow();
        return _handler.HandleAsync(
            new BrokerRequest(Guid.NewGuid(), operation, now, now.AddSeconds(30), JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions)),
            TestContext.Current.CancellationToken);
    }

    private async Task<SessionRequest> SignInAsync()
    {
        var response = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("josh.lovelace", FakeDirectory.Password, PortalSession));
        return new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, PortalSession);
    }

    private static string Id(AdminUserDetails user) => user.Summary.Id.ToString("D");

    private Task<BrokerResponse> ResetAsync(SessionRequest session, AdminUserDetails user, string password = NewPassword) =>
        SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(session, Id(user), password, MustChangeAtNextSignIn: true, Unlock: true));

    private Task<BrokerResponse> SetEnabledAsync(SessionRequest session, AdminUserDetails user, bool enabled) =>
        SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(session, Id(user), enabled));

    private List<string> Changes() => [.. _directory.AdminCalls.Where(call => !call.StartsWith("search", StringComparison.Ordinal))];

    [Fact]
    public async Task Members_of_the_admin_group_get_the_console_and_everyone_else_is_refused()
    {
        var session = await SignInAsync();
        Assert.True((await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!.IsAdmin);

        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        Assert.False(capabilities.IsAdmin);
        Assert.True(capabilities.ConsoleEnabled);
        Assert.Null(capabilities.RecentSignInUntil);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Ann)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, Id(FakeDirectory.LockedBob)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await ResetAsync(session, FakeDirectory.Ann)).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Without_an_admin_group_the_console_is_off()
    {
        _handler = CreateBroker(("Admin:Group", ""));
        var session = await SignInAsync();

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

        Assert.False(capabilities.IsAdmin);
        Assert.False(capabilities.ConsoleEnabled);
        Assert.Equal(AdminErrorCodes.ConsoleDisabled, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Admin_operations_need_a_valid_session()
    {
        var forged = new SessionRequest("t1.forged.ticket", PortalSession);

        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(AdminOperations.Capabilities, forged)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(forged, "ann"))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Searches_run_as_the_admin_with_the_text_escaped_and_at_most_fifty_results()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, "*)(objectClass=*", PageSize: 500));

        Assert.True(response.Success, response.ErrorMessage);
        var search = _directory.LastSearch!;
        Assert.Equal(AdminUserSearchRequest.MaxPageSize, search.PageSize);
        Assert.Contains(@"\2a\29\28objectClass=\2a", search.LdapFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("*)(objectClass=*", search.LdapFilter, StringComparison.Ordinal);
        Assert.StartsWith("(&(objectCategory=person)(objectClass=user)", search.LdapFilter, StringComparison.Ordinal);
        Assert.Equal("search *)(objectClass=* by josh.lovelace", Assert.Single(_directory.AdminCalls));
    }

    [Fact]
    public async Task Search_finds_users_by_name()
    {
        var session = await SignInAsync();

        var result = (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, " ann "))).PayloadAs<AdminUserSearchResult>()!;

        Assert.Equal("ann.example", Assert.Single(result.Users).SamAccountName);
        Assert.Equal("ann", _directory.LastSearch!.Text);
    }

    [Theory]
    [InlineData("CN=Ann Example,OU=Staff,DC=example,DC=test")]
    [InlineData("ann.example")]
    [InlineData("")]
    [InlineData("S-1-5-32-544")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public async Task Targets_are_only_accepted_as_an_object_guid_or_a_domain_sid(string target)
    {
        var session = await SignInAsync();

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, target))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, target))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Users_can_be_read_by_object_guid_or_sid()
    {
        var session = await SignInAsync();

        var byGuid = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Ann)));
        var bySid = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, FakeDirectory.Ann.Summary.Sid.ToLowerInvariant()));
        var missing = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Guid.NewGuid().ToString("D")));

        Assert.Equal("ann.example", byGuid.PayloadAs<AdminUserDetails>()!.Summary.SamAccountName);
        Assert.Equal("ann.example", bySid.PayloadAs<AdminUserDetails>()!.Summary.SamAccountName);
        Assert.Equal(AdminErrorCodes.NotFound, missing.ErrorCode);
    }

    [Fact]
    public async Task Password_resets_need_a_recent_sign_in()
    {
        var session = await SignInAsync();
        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        Assert.Equal(_time.GetUtcNow().AddMinutes(15), capabilities.RecentSignInUntil);

        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await ResetAsync(session, FakeDirectory.LockedBob)).ErrorCode);
        Assert.Empty(Changes());

        var fresh = await SignInAsync();
        var reset = await ResetAsync(fresh, FakeDirectory.LockedBob);

        Assert.True(reset.Success, reset.ErrorMessage);
        var user = reset.PayloadAs<AdminUserDetails>()!;
        Assert.True(user.PasswordMustChange);
        Assert.False(user.Summary.LockedOut);
        Assert.Equal(NewPassword, _directory.ResetPasswords[FakeDirectory.LockedBob.Summary.Id]);
        Assert.Equal($"reset {FakeDirectory.LockedBob.Summary.Id} by josh.lovelace", Assert.Single(Changes()));
    }

    [Fact]
    public async Task Everyday_actions_on_ordinary_accounts_work_with_an_older_sign_in()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var unlocked = await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, Id(FakeDirectory.LockedBob)));
        var disabled = await SetEnabledAsync(session, FakeDirectory.Ann, false);

        Assert.False(unlocked.PayloadAs<AdminUserDetails>()!.Summary.LockedOut);
        Assert.False(disabled.PayloadAs<AdminUserDetails>()!.Summary.Enabled);
    }

    [Fact]
    public async Task Actions_on_protected_accounts_need_a_recent_sign_in_within_the_configured_age()
    {
        _handler = CreateBroker(("Admin:ProtectedActionMaxSignInAge", "00:05:00"));
        var session = await SignInAsync();
        Assert.True((await SetEnabledAsync(session, FakeDirectory.ProtectedDana, false)).Success);

        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SetEnabledAsync(session, FakeDirectory.ProtectedDana, true)).ErrorCode);
        Assert.Single(Changes());
    }

    [Fact]
    public async Task Actions_on_protected_accounts_can_be_turned_off()
    {
        _handler = CreateBroker(("Admin:AllowProtectedAccounts", "false"));
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await ResetAsync(session, FakeDirectory.ProtectedDana)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await SetEnabledAsync(session, FakeDirectory.ProtectedDana, false)).ErrorCode);
        Assert.True((await SetEnabledAsync(session, FakeDirectory.Ann, false)).Success);
        Assert.Single(Changes());
    }

    [Fact]
    public async Task Krbtgt_is_never_changed_however_it_is_named()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await ResetAsync(session, FakeDirectory.Krbtgt)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await SetEnabledAsync(session, FakeDirectory.Krbtgt, true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount,
            (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, FakeDirectory.Krbtgt.Summary.Sid))).ErrorCode);
        Assert.True((await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Krbtgt)))).PayloadAs<AdminUserDetails>()!.IsCritical);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Admins_cannot_disable_themselves()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.SelfAction, (await SetEnabledAsync(session, FakeDirectory.JoshAsTarget, false)).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Directory_refusals_come_back_as_clear_errors()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.PasswordRejected, (await ResetAsync(session, FakeDirectory.Ann, "short")).ErrorCode);

        _directory.NextChangeOutcome = AdminChangeOutcome.AccessDenied;
        Assert.Equal(AdminErrorCodes.AccessDenied, (await SetEnabledAsync(session, FakeDirectory.Ann, false)).ErrorCode);
    }

    [Fact]
    public async Task The_audit_log_names_admin_target_action_and_outcome_but_never_the_password()
    {
        var session = await SignInAsync();

        await ResetAsync(session, FakeDirectory.Ann);
        await ResetAsync(session, FakeDirectory.Krbtgt);

        var admin = _log.GetSnapshot().Where(record => record.Id.Id is >= 7000 and < 8000).ToList();
        Assert.Collection(admin,
            done =>
            {
                Assert.Equal(LogLevel.Information, done.Level);
                Assert.Contains("josh.lovelace", done.Message, StringComparison.Ordinal);
                Assert.Contains("ann.example", done.Message, StringComparison.Ordinal);
                Assert.Contains("reset password", done.Message, StringComparison.Ordinal);
                Assert.Contains("succeeded", done.Message, StringComparison.Ordinal);
            },
            refused =>
            {
                Assert.Equal(LogLevel.Warning, refused.Level);
                Assert.Contains("krbtgt", refused.Message, StringComparison.Ordinal);
                Assert.Contains("refused", refused.Message, StringComparison.Ordinal);
            });
        Assert.DoesNotContain(_log.GetSnapshot(), record => record.Message.Contains(NewPassword, StringComparison.Ordinal));
        Assert.DoesNotContain(NewPassword, new AdminPasswordResetRequest(session, "x", NewPassword, true, false).ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("CN=Ann,OU=Staff,OU=Home,DC=example,DC=test", "example.test/Home/Staff")]
    [InlineData(@"CN=Smith\, Ann,OU=R\2cD,DC=example,DC=test", "example.test/R,D")]
    [InlineData("CN=Administrator,CN=Users,DC=example,DC=test", "example.test/Users")]
    public void Container_paths_read_like_aduc(string distinguishedName, string expected)
    {
        Assert.Equal(expected, AdminDirectoryText.ContainerPath(distinguishedName));
    }
}
