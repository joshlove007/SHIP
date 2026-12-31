using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PasswordTests
{
    private const string PortalSession = TestBroker.PortalSession;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time);

    private Task<BrokerResponse> SendAsync(string operation, object? payload) => Broker.SendAsync(_time, operation, payload);
    private Task<BrokerResponse> SignInAsync(string username, string password = FakeDirectory.Password, string portalSession = PortalSession) =>
        SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, password, portalSession));

    [Theory]
    [InlineData("jordan.langley")]
    [InlineData("EXAMPLE\\jordan.langley")]
    [InlineData(" Jordan.Langley@example.test ")]
    public async Task A_correct_password_gives_a_ticket_that_reads_the_profile(string username)
    {
        var signIn = await SignInAsync(username);

        Assert.True(signIn.Success, signIn.ErrorMessage);
        var result = signIn.PayloadAs<SignInResult>()!;
        Assert.Equal(FakeDirectory.Jordan.Sid, result.Account.Sid);
        Assert.Equal(_time.GetUtcNow() + SessionTicketService.Lifetime, result.ExpiresAt);

        var profile = await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(result.Ticket, PortalSession));
        Assert.True(profile.Success);
        Assert.Equal("Jordan Langley", profile.PayloadAs<UserProfile>()!.Account.DisplayName);
    }

    [Theory]
    [InlineData("jordan.langley", "wrong")]
    [InlineData("nobody.here", FakeDirectory.Password)]
    [InlineData("gone.away", FakeDirectory.Password)]
    [InlineData("Administrator", FakeDirectory.Password)]
    public async Task Wrong_passwords_unknown_disabled_and_built_in_accounts_all_get_the_same_answer(string username, string password)
    {
        var response = await SignInAsync(username, password);

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, response.ErrorCode);
    }

    [Fact]
    public async Task The_built_in_administrator_is_refused_without_trying_its_password()
    {
        await SignInAsync("Administrator");

        Assert.Equal(0, _directory.PasswordChecks);
    }

    [Fact]
    public async Task An_expired_password_is_reported_only_when_it_was_right()
    {
        Assert.Equal(BrokerErrorCodes.PasswordChangeRequired, (await SignInAsync("old.timer")).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await SignInAsync("old.timer", "wrong")).ErrorCode);
    }

    [Fact]
    public async Task Repeated_failures_throttle_the_account_quietly_without_asking_the_directory_until_the_window_passes()
    {
        for (var i = 0; i < SignInThrottle.MaxAttempts; i++)
        {
            await SignInAsync("jordan.langley", "wrong");
        }

        var checks = _directory.PasswordChecks;
        var throttled = await SignInAsync("JORDAN.LANGLEY@example.test");
        // Indistinguishable from a wrong password, so it doesn't reveal that the account exists.
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, throttled.ErrorCode);
        Assert.Equal(checks, _directory.PasswordChecks);

        _time.Advance(SignInThrottle.Window);
        Assert.True((await SignInAsync("jordan.langley")).Success);
    }

    [Fact]
    public async Task Made_up_usernames_cannot_flush_a_throttled_account_out_of_the_throttle()
    {
        for (var i = 0; i < SignInThrottle.MaxAttempts; i++)
        {
            await SignInAsync("jordan.langley", "wrong");
        }

        for (var i = 0; i < 2_000; i++)
        {
            await SignInAsync($"nobody{i}", "wrong");
        }

        var checks = _directory.PasswordChecks;
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await SignInAsync("jordan.langley")).ErrorCode);
        Assert.Equal(checks, _directory.PasswordChecks);
    }

    [Fact]
    public void A_full_throttle_table_refuses_new_accounts_instead_of_evicting_live_counters()
    {
        var throttle = new SignInThrottle(_time);
        for (var i = 0; i < SignInThrottle.MaxTracked; i++)
        {
            Assert.True(throttle.TryReserveAttempt($"S-1-5-21-{i}"));
        }

        Assert.False(throttle.TryReserveAttempt("S-1-5-21-new"));
        Assert.True(throttle.TryReserveAttempt("S-1-5-21-0"));

        _time.Advance(SignInThrottle.Window);
        Assert.True(throttle.TryReserveAttempt("S-1-5-21-new"));
    }

    [Fact]
    public async Task Concurrent_attempts_cannot_exceed_the_attempt_budget()
    {
        _directory.CheckDelay = TimeSpan.FromMilliseconds(50);

        await Task.WhenAll(Enumerable.Range(0, 40).Select(_ => SignInAsync("jordan.langley", "wrong")));

        Assert.Equal(SignInThrottle.MaxAttempts, _directory.PasswordChecks);
    }

    [Fact]
    public async Task Tickets_only_work_with_their_own_portal_session_and_only_while_the_account_is_enabled()
    {
        var ticket = (await SignInAsync("jordan.langley")).PayloadAs<SignInResult>()!.Ticket;

        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(ticket, "another-portal-session-01"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(ticket + "x", PortalSession))).ErrorCode);

        _directory.Replace(FakeDirectory.Jordan with { IsEnabled = false });
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(ticket, PortalSession))).ErrorCode);
    }

    [Theory]
    [InlineData(null, FakeDirectory.Password, PortalSession)]
    [InlineData("jordan.langley", "", PortalSession)]
    [InlineData("jordan.langley", FakeDirectory.Password, "short")]
    [InlineData("bad\nname", FakeDirectory.Password, PortalSession)]
    [InlineData("jordan.langley", FakeDirectory.Password + "\0anything", PortalSession)]
    public async Task Malformed_sign_in_requests_are_rejected_before_any_lookup(string? username, string password, string portalSession)
    {
        var response = await SignInAsync(username!, password, portalSession);

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.Equal(0, _directory.PasswordChecks);
    }

    [Fact]
    public async Task Failed_sign_ins_take_at_least_the_minimum_time()
    {
        var broker = TestBroker.Create(_directory, TimeProvider.System, TimeSpan.FromMilliseconds(300));
        var started = System.Diagnostics.Stopwatch.StartNew();

        await broker.SendAsync(TimeProvider.System, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("nobody.here", "x", PortalSession));

        Assert.True(started.Elapsed >= TimeSpan.FromMilliseconds(280), $"took {started.Elapsed}");
    }

    [Fact]
    public void The_portal_password_check_never_prints_the_passwords()
    {
        var check = new Ship.Portal.Components.Common.PasswordCheck(null, "Secret-1!", Confirm: "Secret-2!");

        Assert.DoesNotContain("Secret", check.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Sign_in_requests_never_print_the_password()
    {
        Assert.DoesNotContain("Secret!", new PasswordSignInRequest("jordan", "Secret!", PortalSession).ToString(), StringComparison.Ordinal);
    }

    private Task<BrokerResponse> ChangeAsync(string username, string current, string next) =>
        SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest(username, current, next));

    [Fact]
    public async Task Changing_a_password_needs_the_current_one_and_then_the_new_one_signs_in()
    {
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await ChangeAsync("jordan.langley", "wrong", "Brand-New-Pass-1")).ErrorCode);

        var changed = await ChangeAsync("jordan.langley", FakeDirectory.Password, "Brand-New-Pass-1");

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal(FakeDirectory.Jordan.Sid, changed.PayloadAs<PasswordChangeResult>()!.Account.Sid);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await SignInAsync("jordan.langley", FakeDirectory.Password)).ErrorCode);
        Assert.True((await SignInAsync("jordan.langley", "Brand-New-Pass-1")).Success);
    }

    [Fact]
    public async Task An_expired_password_can_be_changed_with_the_current_one()
    {
        Assert.True((await ChangeAsync("old.timer", FakeDirectory.Password, "Brand-New-Pass-1")).Success);
    }

    [Fact]
    public async Task A_new_password_that_breaks_the_rules_is_reported_as_rejected()
    {
        var response = await ChangeAsync("jordan.langley", FakeDirectory.Password, "short");

        Assert.Equal(BrokerErrorCodes.PasswordRejected, response.ErrorCode);
    }

    [Fact]
    public async Task Password_changes_share_the_sign_in_throttle_and_refuse_built_in_accounts()
    {
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await ChangeAsync("Administrator", FakeDirectory.Password, "Brand-New-Pass-1")).ErrorCode);
        Assert.Equal(0, _directory.PasswordChecks);

        for (var i = 0; i < SignInThrottle.MaxAttempts; i++)
        {
            await SignInAsync("jordan.langley", "wrong");
        }

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, (await ChangeAsync("jordan.langley", FakeDirectory.Password, "Brand-New-Pass-1")).ErrorCode);
    }

    [Fact]
    public async Task A_new_password_with_an_embedded_nul_is_refused_instead_of_being_cut_short()
    {
        var response = await ChangeAsync("jordan.langley", FakeDirectory.Password, "Brand-New-Pass-1\0ignored");

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.True((await SignInAsync("jordan.langley", FakeDirectory.Password)).Success);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("no.such.operation")]
    public async Task Requests_for_a_missing_or_unknown_operation_get_a_clear_answer(string? operation)
    {
        var response = await SendAsync(operation!, null);

        Assert.Equal(BrokerErrorCodes.UnknownOperation, response.ErrorCode);
    }

    [Fact]
    public async Task The_password_policy_is_available_without_signing_in()
    {
        var response = await SendAsync(BrokerOperations.GetPasswordPolicy, null);

        Assert.Equal(FakeDirectory.Policy, response.PayloadAs<PasswordPolicy>());
    }

    [Fact]
    public void Password_change_requests_never_print_passwords()
    {
        var text = new PasswordChangeRequest("jordan", "Old-Secret!", "New-Secret!").ToString();

        Assert.DoesNotContain("Secret", text, StringComparison.Ordinal);
    }
}
