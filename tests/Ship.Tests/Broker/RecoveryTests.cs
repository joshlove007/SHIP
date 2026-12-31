using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class RecoveryTests
{
    private const string PortalSession = TestBroker.PortalSession;
    private const string NewPassword = "Brand-New-Secret-42";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:AllowedOus:0"] = "CN=Users,DC=example,DC=test",
    };

    private TimeSpan _floor = TimeSpan.Zero;
    private IBrokerRequestHandler? _broker;
    private Ship.Broker.Core.Operations.DirectoryWriteLock? _writes;

    public RecoveryTests()
    {
        _directory.Add("1200", "domain.admin", "admin@personal.example", adminCount: 1);
        _directory.Add("1201", "nested.admin", "nested@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);
        _directory.Add("1202", "backup.operator", "backup@personal.example", groups: [FakeDirectory.DomainUsers, "S-1-5-32-551"]);
        var unknownGroups = _directory.Add("1203", "groups.unknown", "unknown@personal.example");
        _directory.Recovery[unknownGroups.Sid] = ("unknown@personal.example", 0, null);
        _directory.Add("1204", "no.email", null);
        _directory.Add("1205", "elsewhere", "elsewhere@personal.example", container: "OU=Elsewhere,DC=example,DC=test");
        // Looks like it is in CN=Users, but the comma is part of the name: the account sits at the domain root.
        var tricky = new DirectoryAccount("S-1-5-21-100-200-300-1206", "tricky", "tricky@example.test", "tricky", @"CN=tricky\,CN=Users,DC=example,DC=test", true);
        _directory.Replace(tricky);
        _directory.Recovery[tricky.Sid] = ("tricky@personal.example", 0, [FakeDirectory.DomainUsers]);
        _directory.Add("1207", "switched.off", "off@personal.example", enabled: false);
        _directory.Recovery[FakeDirectory.BuiltInAdministrator.Sid] = ("administrator@personal.example", 0, [FakeDirectory.DomainUsers]);
    }

    public static TheoryData<string> IneligibleUsernames =>
    [
        "nobody.here", "domain.admin", "nested.admin", "backup.operator", "groups.unknown", "no.email", "elsewhere", "tricky",
        "switched.off", "Administrator",
    ];

    private IBrokerRequestHandler Broker => _broker ??=
        TestBroker.Create(_directory, _time, _floor, _policy, services => services.AddSingleton<IBrokerMailer>(_mailer), _logs,
            built: provider => _writes = provider.GetRequiredService<Ship.Broker.Core.Operations.DirectoryWriteLock>());

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> StartAsync(string username) =>
        SendAsync(RecoveryOperations.Start, new RecoveryStartRequest(username, PortalSession));

    private Task<BrokerResponse> VerifyAsync(string username, string code, string portalSession = PortalSession) =>
        SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest(username, code, portalSession));

    private Task<BrokerResponse> ResetAsync(string? token, string password = NewPassword, string portalSession = PortalSession) =>
        SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(token!, portalSession, password));

    private async Task<string> CodeForAsync(string username)
    {
        Assert.True((await StartAsync(username)).Success);
        return FakeMailer.CodeIn(await _mailer.NextAsync());
    }

    private async Task<RecoveryVerifyResult> VerifiedAsync(string username = "jordan.langley")
    {
        var verify = await VerifyAsync(username, await CodeForAsync(username));
        Assert.True(verify.Success, verify.ErrorMessage);
        return verify.PayloadAs<RecoveryVerifyResult>()!;
    }

    [Fact]
    public async Task The_code_goes_to_the_recovery_email_and_leads_to_a_reset_unlock_and_notice()
    {
        var code = await CodeForAsync("Jordan.Langley@example.test");
        var mail = _mailer.Sent.Single();
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, mail.To);
        Assert.Contains(code, mail.HtmlBody, StringComparison.Ordinal);

        var verify = await VerifyAsync("jordan.langley", code);
        Assert.True(verify.Success, verify.ErrorMessage);
        var verified = verify.PayloadAs<RecoveryVerifyResult>()!;
        Assert.Equal("jordan.langley", verified.SamAccountName);
        Assert.Equal(_time.GetUtcNow() + ResetTokenService.Lifetime, verified.ExpiresAt);

        var reset = await ResetAsync(verified.ResetToken);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
        Assert.Contains(FakeDirectory.Jordan.Sid, _directory.Unlocked);
        var notice = await _mailer.NextAsync();
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, notice.To);
        Assert.Equal("Your password was reset", notice.Subject);
        Assert.True((await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", NewPassword, PortalSession))).Success);
    }

    [Fact]
    public async Task A_reset_waits_for_other_directory_changes_and_a_busy_broker_leaves_the_token_for_another_try()
    {
        var verified = await VerifiedAsync();
        var held = await _writes!.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken);
        var now = _time.GetUtcNow();
        var payload = JsonSerializer.SerializeToElement(new RecoveryResetRequest(verified.ResetToken!, PortalSession, NewPassword), ChannelProtocol.JsonOptions);

        // A request that may wait no time at all for the change holding the lock.
        var busy = await Broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), RecoveryOperations.Reset, now, now, payload), TestContext.Current.CancellationToken);
        var changedWhileBusy = _directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid);
        held!.Dispose();
        var reset = await ResetAsync(verified.ResetToken);

        Assert.Equal(BrokerErrorCodes.Busy, busy.ErrorCode);
        Assert.False(changedWhileBusy);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public async Task A_reset_that_waited_for_another_change_is_refused_when_recovery_was_turned_off_meanwhile()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Recovery": { "Enabled": true, "AllowedOus": [ "CN=Users,DC=example,DC=test" ] } }""");
        _broker = TestBroker.Create(_directory, _time, _floor, services: services => services.AddSingleton<IBrokerMailer>(_mailer), logs: _logs, policyFile: file,
            built: provider => _writes = provider.GetRequiredService<Ship.Broker.Core.Operations.DirectoryWriteLock>());
        var verified = await VerifiedAsync();
        var held = await _writes!.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken);

        // The reset queues behind a Settings change that turns recovery off.
        var reset = ResetAsync(verified.ResetToken);
        file.Edit("""{ "Recovery": { "Enabled": false, "AllowedOus": [ "CN=Users,DC=example,DC=test" ] } }""");
        held!.Dispose();
        var response = await reset;

        Assert.False(response.Success);
        Assert.Equal(RecoveryErrorCodes.Unavailable, response.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid));
    }

    [Theory]
    [MemberData(nameof(IneligibleUsernames))]
    public async Task Ineligible_accounts_get_the_same_answer_as_an_eligible_one_and_no_code(string username)
    {
        var eligible = await StartAsync("jordan.langley");
        var response = await StartAsync(username);

        Assert.True(response.Success);
        Assert.Equal(eligible.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.All(_mailer.Sent, mail => Assert.Equal(FakeDirectory.JordanRecoveryEmail, mail.To));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6002 && record.Message.Contains(username, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_directory_error_on_an_existing_account_gets_the_same_answer_as_an_unknown_one()
    {
        var unknown = await StartAsync("nobody.here");
        _directory.FailRecoveryLookups = true;

        var response = await StartAsync("jordan.langley");

        Assert.True(response.Success);
        Assert.Equal(unknown.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6012);
    }

    [Theory]
    [InlineData("jordan.langley")]
    [InlineData("nobody.here")]
    [InlineData("domain.admin")]
    [InlineData("no.email")]
    public async Task Every_start_takes_the_same_minimum_time(string username)
    {
        _floor = TimeSpan.FromSeconds(3.5);

        var response = StartAsync(username);

        Assert.False(response.IsCompleted);
        _time.Advance(_floor - TimeSpan.FromMilliseconds(1));
        await Task.Delay(20, TestContext.Current.CancellationToken);
        Assert.False(response.IsCompleted);
        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True((await response.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken)).Success);
    }

    [Fact]
    public async Task Failed_verifications_take_the_minimum_time_too()
    {
        _floor = TimeSpan.FromSeconds(3.5);

        var response = VerifyAsync("nobody.here", "12345678");

        // Never before the floor, however far the request got before it started waiting.
        Assert.True((await TestBroker.AdvanceUntilDoneAsync(_time, _floor * 2, response))[0] >= _floor);
        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await response).ErrorCode);
    }

    [Fact]
    public async Task Wrong_codes_and_unknown_accounts_get_one_answer_and_five_misses_burn_the_code()
    {
        var code = await CodeForAsync("jordan.langley");
        var wrong = code == "00000000" ? "11111111" : "00000000";

        var unknown = await VerifyAsync("nobody.here", code);
        var noCode = await VerifyAsync("elsewhere", code);
        Assert.Equal(RecoveryErrorCodes.InvalidCode, unknown.ErrorCode);
        Assert.Equal(unknown.ErrorMessage, noCode.ErrorMessage);
        for (var i = 0; i < OneTimeCodeService.MaxTries; i++)
        {
            var miss = await VerifyAsync("jordan.langley", wrong);
            Assert.Equal(RecoveryErrorCodes.InvalidCode, miss.ErrorCode);
            Assert.Equal(unknown.ErrorMessage, miss.ErrorMessage);
        }

        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("jordan.langley", code)).ErrorCode);
    }

    [Fact]
    public async Task Asking_again_within_a_minute_sends_nothing_and_later_replaces_the_code()
    {
        var first = await CodeForAsync("jordan.langley");

        Assert.True((await StartAsync("jordan.langley")).Success);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));

        _time.Advance(OneTimeCodeService.ResendCooldown);
        var second = await CodeForAsync("jordan.langley");
        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("jordan.langley", first)).ErrorCode);
        Assert.True((await VerifyAsync("jordan.langley", second)).Success);
    }

    [Fact]
    public async Task Repeated_attempts_throttle_the_account_even_with_the_right_code()
    {
        var code = await CodeForAsync("jordan.langley");
        for (var i = 0; i < OneTimeCodeService.MaxTries; i++)
        {
            await VerifyAsync("jordan.langley", "99999999");
        }

        _time.Advance(OneTimeCodeService.ResendCooldown);
        code = await CodeForAsync("jordan.langley");
        for (var i = 0; i < SignInThrottle.MaxAttempts - OneTimeCodeService.MaxTries - 2; i++)
        {
            await VerifyAsync("jordan.langley", code == "99999999" ? "88888888" : "99999999");
        }

        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("jordan.langley", code)).ErrorCode);
    }

    [Fact]
    public async Task A_reset_token_works_once()
    {
        var verified = await VerifiedAsync();

        Assert.True((await ResetAsync(verified.ResetToken)).Success);
        var again = await ResetAsync(verified.ResetToken, "Another-Secret-43");

        Assert.Equal(RecoveryErrorCodes.InvalidToken, again.ErrorCode);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public async Task A_reset_whose_answer_was_lost_uses_up_the_token()
    {
        var verified = await VerifiedAsync();
        _directory.LoseResetResponses = true;

        await Assert.ThrowsAsync<TimeoutException>(() => ResetAsync(verified.ResetToken));
        _directory.LoseResetResponses = false;
        var again = await ResetAsync(verified.ResetToken, "Another-Secret-43");

        Assert.Equal(RecoveryErrorCodes.InvalidToken, again.ErrorCode);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public async Task A_new_password_with_an_embedded_nul_is_refused_instead_of_being_cut_short()
    {
        var verified = await VerifiedAsync();

        var response = await ResetAsync(verified.ResetToken, "Brand-New-Secret-42\0ignored");

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid));
    }

    [Fact]
    public async Task A_reset_token_only_works_in_the_portal_session_that_verified_the_code()
    {
        var verified = await VerifiedAsync();

        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await ResetAsync(verified.ResetToken, portalSession: "another-portal-session-42")).ErrorCode);
        Assert.Equal(0, _directory.Resets);
        Assert.True((await ResetAsync(verified.ResetToken)).Success);
    }

    [Fact]
    public async Task A_reset_token_cant_be_moved_to_another_account_or_used_after_it_expires()
    {
        var verified = await VerifiedAsync();
        var parts = verified.ResetToken!.Split('.');
        var body = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(System.Buffers.Text.Base64Url.DecodeFromChars(parts[1]))!;
        body["sid"] = JsonSerializer.SerializeToElement(FakeDirectory.Expired.Sid);
        var forged = $"{parts[0]}.{System.Buffers.Text.Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(body))}.{parts[2]}";

        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await ResetAsync(forged)).ErrorCode);
        _time.Advance(ResetTokenService.Lifetime);
        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await ResetAsync(verified.ResetToken)).ErrorCode);
        Assert.Equal(0, _directory.Resets);
    }

    [Fact]
    public async Task A_password_the_domain_rejects_leaves_the_token_usable_for_another_try()
    {
        var verified = await VerifiedAsync();

        var rejected = await ResetAsync(verified.ResetToken, "short");
        Assert.Equal(BrokerErrorCodes.PasswordRejected, rejected.ErrorCode);
        Assert.True((await ResetAsync(verified.ResetToken)).Success);
    }

    [Fact]
    public async Task An_account_that_became_protected_after_the_code_is_not_reset()
    {
        var verified = await VerifiedAsync();
        _directory.Recovery[FakeDirectory.Jordan.Sid] = (FakeDirectory.JordanRecoveryEmail, 1, [FakeDirectory.DomainUsers]);

        var reset = await ResetAsync(verified.ResetToken);

        Assert.Equal(BrokerErrorCodes.Denied, reset.ErrorCode);
        Assert.Equal(0, _directory.Resets);
    }

    [Fact]
    public async Task Unlocking_and_the_notice_follow_the_policy()
    {
        _policy["Recovery:UnlockOnReset"] = "false";
        _policy["Recovery:NotifyOnReset"] = "false";
        var verified = await VerifiedAsync();

        Assert.True((await ResetAsync(verified.ResetToken)).Success);

        Assert.Empty(_directory.Unlocked);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    private Task<BrokerResponse> UnlockAsync(string? token, string portalSession = PortalSession) =>
        SendAsync(RecoveryOperations.Unlock, new RecoveryUnlockRequest(token!, portalSession));

    [Fact]
    public async Task A_locked_out_user_can_unlock_and_keep_the_password()
    {
        var verified = await VerifiedAsync();
        Assert.True(verified.CanReset);
        Assert.True(verified.CanUnlock);

        var unlock = await UnlockAsync(verified.ResetToken);

        Assert.True(unlock.Success, unlock.ErrorMessage);
        Assert.Equal("jordan.langley", unlock.PayloadAs<RecoveryUnlockResult>()!.SamAccountName);
        Assert.Contains(FakeDirectory.Jordan.Sid, _directory.Unlocked);
        Assert.Empty(_directory.ChangedPasswords);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6013);
        // The token is used up, for a reset as well.
        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await UnlockAsync(verified.ResetToken)).ErrorCode);
        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await ResetAsync(verified.ResetToken)).ErrorCode);
    }

    [Theory]
    [InlineData("PasswordOnly", "true", true, false)]
    [InlineData("PasswordOrUnlock", "false", true, false)]
    [InlineData("UnlockOnly", "false", false, true)]
    public async Task A_profile_decides_whether_recovery_resets_unlocks_or_either(string allows, string unlockOnReset, bool canReset, bool canUnlock)
    {
        _policy["Recovery:Allows"] = allows;
        _policy["Recovery:UnlockOnReset"] = unlockOnReset;
        var verified = await VerifiedAsync();
        Assert.Equal(canReset, verified.CanReset);
        Assert.Equal(canUnlock, verified.CanUnlock);

        // Asked for anyway, what the profile doesn't allow is refused and nothing changes.
        if (!canUnlock)
        {
            var refused = await UnlockAsync(verified.ResetToken);
            Assert.Equal(BrokerErrorCodes.Denied, refused.ErrorCode);
            Assert.Empty(_directory.Unlocked);
            Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6014);
            Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 6007);
            Assert.True((await ResetAsync(verified.ResetToken)).Success);
        }
        else
        {
            Assert.Equal(BrokerErrorCodes.Denied, (await ResetAsync(verified.ResetToken)).ErrorCode);
            Assert.Empty(_directory.ChangedPasswords);
            Assert.True((await UnlockAsync(verified.ResetToken)).Success);
            Assert.Contains(FakeDirectory.Jordan.Sid, _directory.Unlocked);
        }
    }

    [Fact]
    public async Task An_unlock_needs_the_session_that_verified_and_an_account_that_is_still_eligible()
    {
        var verified = await VerifiedAsync();
        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await UnlockAsync(verified.ResetToken, "another-" + PortalSession)).ErrorCode);
        Assert.Equal(RecoveryErrorCodes.InvalidToken, (await UnlockAsync("r5.forged.token")).ErrorCode);

        _directory.Recovery[FakeDirectory.Jordan.Sid] = (FakeDirectory.JordanRecoveryEmail, 1, [FakeDirectory.DomainUsers]);

        Assert.Equal(BrokerErrorCodes.Denied, (await UnlockAsync(verified.ResetToken)).ErrorCode);
        Assert.Empty(_directory.Unlocked);
    }

    [Fact]
    public async Task Recovery_is_refused_while_disabled()
    {
        _policy.Remove("Recovery:Enabled");

        await AssertUnavailableAsync();
    }

    [Fact]
    public async Task Recovery_is_refused_while_mail_isnt_configured()
    {
        _mailer.IsConfigured = false;

        await AssertUnavailableAsync();
    }

    [Fact]
    public async Task Codes_passwords_and_tokens_never_reach_the_log_or_ToString()
    {
        var code = await CodeForAsync("jordan.langley");
        var verify = await VerifyAsync("jordan.langley", code);
        var token = verify.PayloadAs<RecoveryVerifyResult>()!.ResetToken!;
        Assert.True((await ResetAsync(token, "short")).Success is false);
        Assert.True((await ResetAsync(token)).Success);
        await _mailer.NextAsync();

        var printed = string.Join('\n',
            _logs.GetSnapshot().Select(record => $"{record.Message} {string.Join(' ', record.StructuredState?.Select(pair => pair.Value) ?? [])}"));
        printed += new RecoveryVerifyRequest("jordan.langley", code, PortalSession).ToString() +
                   verify.PayloadAs<RecoveryVerifyResult>()!.ToString() +
                   new RecoveryResetRequest(token, PortalSession, NewPassword).ToString() +
                   _mailer.Sent.First().ToString();
        Assert.Contains("Recovery code sent", printed, StringComparison.Ordinal);
        Assert.Contains("reset through recovery", printed, StringComparison.Ordinal);
        Assert.DoesNotContain(code, printed, StringComparison.Ordinal);
        Assert.DoesNotContain(token, printed, StringComparison.Ordinal);
        Assert.DoesNotContain(NewPassword, printed, StringComparison.Ordinal);
        Assert.DoesNotContain("short", printed, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"CN=Ann,OU=Staff,DC=example,DC=test", true)]
    [InlineData(@"CN=Ann,OU=Kids,OU=Staff,DC=example,DC=test", true)]
    [InlineData(@"cn=ann,ou=staff,dc=EXAMPLE,dc=test", true)]
    [InlineData(@"CN=Ann,OU=Other,DC=example,DC=test", false)]
    [InlineData(@"CN=Ann,OU=NotStaff,DC=example,DC=test", false)]
    [InlineData(@"CN=Ann\,OU=Staff,DC=example,DC=test", false)]
    [InlineData(@"CN=Ann\\,OU=Staff,DC=example,DC=test", true)]
    public void Allowed_ous_include_sub_ous_but_not_lookalike_names(string distinguishedName, bool allowed)
    {
        Assert.Equal(allowed, RecoveryEligibility.IsInAllowedOus(distinguishedName, ["OU=Staff,DC=example,DC=test"]));
        Assert.True(RecoveryEligibility.IsInAllowedOus(distinguishedName, []));
        Assert.False(RecoveryEligibility.IsInAllowedOus(distinguishedName, [" "]));
    }

    private async Task AssertUnavailableAsync()
    {
        var start = await StartAsync("jordan.langley");
        var verify = await VerifyAsync("jordan.langley", "12345678");
        var reset = await ResetAsync("r1.whatever.sig");

        Assert.All([start, verify, reset], response => Assert.Equal(RecoveryErrorCodes.Unavailable, response.ErrorCode));
        Assert.Contains("administrator", start.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }

    public static TheoryData<string> AddressesWithoutAReminder =>
    [
        "nobody@personal.example", "admin@personal.example", "nested@personal.example", "backup@personal.example", "unknown@personal.example",
        "elsewhere@personal.example", "tricky@personal.example", "off@personal.example", "administrator@personal.example",
    ];

    private Task<BrokerResponse> UsernameAsync(string email) => SendAsync(RecoveryOperations.Username, new RecoveryUsernameRequest(email));

    private int Reminders => _mailer.Sent.Count(mail => mail.Subject == "Your username");

    [Fact]
    public async Task A_forgotten_username_goes_to_the_recovery_email_of_the_one_account_that_may_use_recovery()
    {
        var response = await UsernameAsync("  JORDAN@Personal.Example ");

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(RecoveryUsernameOperation.SentMessage, response.PayloadAs<RecoveryUsernameResult>()!.Message);
        var mail = await _mailer.NextAsync();
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, mail.To);
        Assert.Equal("Your username", mail.Subject);
        Assert.Contains("\n\n    jordan.langley\n\n", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains("You can sign in with jordan.langley or jordan.langley@example.test.", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains(">jordan.langley</p>", mail.HtmlBody, StringComparison.Ordinal);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6300 && record.Message.Contains("jordan.langley", StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(AddressesWithoutAReminder))]
    public async Task Unknown_and_ineligible_addresses_get_the_same_answer_as_an_eligible_one_and_no_mail(string address)
    {
        var eligible = await UsernameAsync(FakeDirectory.JordanRecoveryEmail);

        var response = await UsernameAsync(address);

        Assert.True(response.Success);
        Assert.Equal(eligible.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.All(_mailer.Sent, mail => Assert.Equal(FakeDirectory.JordanRecoveryEmail, mail.To));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301);
    }

    [Fact]
    public async Task Only_one_eligible_account_on_the_address_and_only_where_codes_go_gets_a_reminder()
    {
        // A protected account sharing the address doesn't stop the eligible one.
        _directory.Add("1210", "jordan.admin", FakeDirectory.JordanRecoveryEmail, adminCount: 1);
        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);

        // Another value of the attribute isn't the recovery email.
        _directory.OtherMailboxes[FakeDirectory.Jordan.Sid] = ["old@personal.example"];
        Assert.True((await UsernameAsync("old@personal.example")).Success);

        // Two accounts that may both use recovery: neither gets one.
        _directory.Add("1211", "jordan.twin", FakeDirectory.JordanRecoveryEmail);
        _time.Advance(TimeSpan.FromHours(1));
        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("not the recovery email codes go to", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("more than one account", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    public async Task An_undecided_account_on_the_address_stops_the_reminder_only_when_it_might_get_email_codes(bool lookupFails, bool kidsUseEmail)
    {
        // Jordan matches the first profile; the kid, listed first, would be decided by one whose group isn't in the directory,
        // or by any profile when looking the groups up fails for the kid only (Jordan's lookup works).
        _policy["Recovery:AllowedOus:1"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:EmailCode"] = kidsUseEmail ? "Required" : "Off";
        _policy["Recovery:SecurityQuestions"] = "Required";
        _policy["Recovery:Profiles:0:Name"] = "Staff";
        _policy["Recovery:Profiles:0:Groups:0"] = "Domain Users";
        _policy["Recovery:Profiles:0:Ous:0"] = "CN=Users,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:1:Name"] = "Kids";
        _policy["Recovery:Profiles:1:Groups:0"] = "No Such Group";
        _policy["Recovery:Profiles:1:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:Profiles:1:EmailCode"] = kidsUseEmail ? "Required" : "Off";
        _policy["Recovery:Profiles:1:SecurityQuestions"] = "Required";
        _directory.Add("1099", "kid", FakeDirectory.JordanRecoveryEmail, container: "OU=Kids,DC=example,DC=test");
        _directory.FailNextGroupLookups = lookupFails ? 1 : 0;

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        if (kidsUseEmail)
        {
            Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
            Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("kid has that recovery email too", StringComparison.Ordinal) &&
                record.Message.Contains(lookupFails ? "groups failed" : "No Such Group", StringComparison.Ordinal));
        }
        else
        {
            Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
            Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        }

        Assert.Equal(0, _directory.FailNextGroupLookups);
    }

    [Fact]
    public async Task An_undecided_account_known_to_be_in_no_groups_doesnt_stop_the_reminder()
    {
        // The kid's Kids profile names a group that isn't found, but the kid is in no group at all, so only the
        // questions-only default could ever apply to it.
        _policy["Recovery:AllowedOus:1"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:EmailCode"] = "Off";
        _policy["Recovery:SecurityQuestions"] = "Required";
        _policy["Recovery:Profiles:0:Name"] = "Staff";
        _policy["Recovery:Profiles:0:Ous:0"] = "CN=Users,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:1:Name"] = "Kids";
        _policy["Recovery:Profiles:1:Groups:0"] = "No Such Group";
        _policy["Recovery:Profiles:1:EmailCode"] = "Required";
        var kid = _directory.Add("1099", "kid", FakeDirectory.JordanRecoveryEmail, container: "OU=Kids,DC=example,DC=test");
        _directory.Recovery[kid.Sid] = (FakeDirectory.JordanRecoveryEmail, 0, []);

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Fact]
    public async Task An_account_with_unreadable_groups_that_could_never_get_email_codes_doesnt_stop_the_reminder()
    {
        // Jordan's profile sends email codes; nothing the other account could fall under does, whatever its groups.
        _policy["Recovery:AllowedOus:1"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:EmailCode"] = "Off";
        _policy["Recovery:SecurityQuestions"] = "Required";
        _policy["Recovery:Profiles:0:Name"] = "Staff";
        _policy["Recovery:Profiles:0:Ous:0"] = "CN=Users,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        var kid = _directory.Add("1214", "kid.unread", FakeDirectory.JordanRecoveryEmail, container: "OU=Kids,DC=example,DC=test");
        _directory.Recovery[kid.Sid] = (FakeDirectory.JordanRecoveryEmail, 0, null);

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_account_with_unreadable_groups_whose_unprotected_profile_is_settled_doesnt_stop_the_reminder(bool adminsFirst)
    {
        // Unprotected, the kid surely gets the questions-only Kids profile (never the default, which sends email codes);
        // protected, no profile allows it. An Admins profile naming Domain Admins can't apply either way: being in that
        // group would make it protected.
        _policy["Recovery:AllowedOus:1"] = "OU=Kids,DC=example,DC=test";
        var kids = adminsFirst ? 1 : 0;
        if (adminsFirst)
        {
            _policy["Recovery:Profiles:0:Name"] = "Admins";
            _policy["Recovery:Profiles:0:Groups:0"] = "Domain Admins";
            _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        }

        _policy[$"Recovery:Profiles:{kids}:Name"] = "Kids";
        _policy[$"Recovery:Profiles:{kids}:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy[$"Recovery:Profiles:{kids}:EmailCode"] = "Off";
        _policy[$"Recovery:Profiles:{kids}:SecurityQuestions"] = "Required";
        var kid = _directory.Add("1099", "kid.unread", FakeDirectory.JordanRecoveryEmail, container: "OU=Kids,DC=example,DC=test");
        _directory.Recovery[kid.Sid] = (FakeDirectory.JordanRecoveryEmail, 0, null);

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public async Task An_account_on_the_address_whose_groups_cant_be_read_stops_the_reminder(int adminCount, bool protectedProfile)
    {
        if (protectedProfile)
        {
            // With its groups, this admin might have been in the profile that allows it.
            _policy["Recovery:Profiles:0:Name"] = "Administrators";
            _policy["Recovery:Profiles:0:Groups:0"] = "Domain Admins";
            _policy["Recovery:Profiles:0:AllowProtectedAccounts"] = "true";
            _policy["Recovery:Profiles:0:EmailCode"] = "Required";
            _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
        }

        var twin = _directory.Add("1212", "jordan.unread", FakeDirectory.JordanRecoveryEmail);
        _directory.Recovery[twin.Sid] = (FakeDirectory.JordanRecoveryEmail, adminCount, null);

        var response = await UsernameAsync(FakeDirectory.JordanRecoveryEmail);

        Assert.True(response.Success);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("jordan.unread", StringComparison.Ordinal) &&
            record.Message.Contains("couldn't be decided", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_address_on_more_accounts_than_the_limit_gets_no_reminder_and_the_lookup_is_bounded()
    {
        for (var i = 0; i < RecoveryUsernameOperation.MaxMatches; i++)
        {
            _directory.Add($"13{i:00}", $"retired.{i}", FakeDirectory.JordanRecoveryEmail, enabled: false);
        }

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Equal(RecoveryUsernameOperation.MaxMatches, _directory.LastEmailLookupLimit);
    }

    [Fact]
    public async Task A_directory_error_gets_the_same_answer_as_an_unknown_address()
    {
        var unknown = await UsernameAsync("nobody@personal.example");
        _directory.FailRecoveryLookups = true;

        var response = await UsernameAsync(FakeDirectory.JordanRecoveryEmail);

        Assert.True(response.Success);
        Assert.Equal(unknown.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6303);
    }

    [Theory]
    [InlineData(FakeDirectory.JordanRecoveryEmail, false)]
    [InlineData("nobody@personal.example", false)]
    [InlineData("admin@personal.example", false)]
    [InlineData(FakeDirectory.JordanRecoveryEmail, true)]
    public async Task Every_username_reminder_takes_the_same_minimum_time(string address, bool lookupFails)
    {
        _floor = TimeSpan.FromSeconds(3.5);
        _directory.FailRecoveryLookups = lookupFails;

        var response = UsernameAsync(address);

        var took = (await TestBroker.AdvanceUntilDoneAsync(_time, _floor * 2, response))[0];
        Assert.InRange(took, _floor, _floor + TimeSpan.FromMilliseconds(100));
        Assert.True((await response).Success);
    }

    [Fact]
    public async Task One_address_gets_three_reminders_an_hour_and_the_answer_never_changes()
    {
        var answers = new List<string>();
        for (var i = 0; i < RecoveryUsernameOperation.PerAddressPerHour + 2; i++)
        {
            answers.Add((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Payload!.Value.GetRawText());
        }

        Assert.Single(answers.Distinct());
        Assert.Equal(RecoveryUsernameOperation.PerAddressPerHour, await _mailer.CountAfterSettlingAsync(RecoveryUsernameOperation.PerAddressPerHour));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("reminders in the last hour", StringComparison.Ordinal));

        _time.Advance(TimeSpan.FromHours(1));
        await UsernameAsync(FakeDirectory.JordanRecoveryEmail);
        Assert.Equal(RecoveryUsernameOperation.PerAddressPerHour + 1, await _mailer.CountAfterSettlingAsync(RecoveryUsernameOperation.PerAddressPerHour + 1));
    }

    [Fact]
    public async Task Reminders_past_the_address_limit_dont_use_up_the_accounts_recovery_attempts()
    {
        for (var i = 0; i < SignInThrottle.MaxAttempts; i++)
        {
            await UsernameAsync(FakeDirectory.JordanRecoveryEmail);
        }

        Assert.True((await StartAsync("jordan.langley")).Success);

        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(mail => mail.Subject == "Your password reset code", 1));
    }

    [Fact]
    public async Task Reminders_share_the_accounts_recovery_attempts()
    {
        for (var i = 0; i < SignInThrottle.MaxAttempts; i++)
        {
            await StartAsync("jordan.langley");
        }

        Assert.True((await UsernameAsync(FakeDirectory.JordanRecoveryEmail)).Success);

        await _mailer.CountAfterSettlingAsync();
        Assert.Equal(0, Reminders);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6301 && record.Message.Contains("throttled", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-address")]
    [InlineData("jordan@personal")]
    [InlineData("jordan@personal.example\r\nBcc: someone@example.test")]
    [InlineData("Jordan <jordan@personal.example>")]
    public async Task Anything_but_an_email_address_is_an_invalid_request_without_a_lookup(string email)
    {
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await UsernameAsync(email)).ErrorCode);
        Assert.Equal(0, _directory.EmailLookups);
    }

    [Theory]
    [InlineData("Recovery:UsernameReminders", "false")]
    [InlineData("Recovery:Enabled", "false")]
    [InlineData(null, null)]
    public async Task Reminders_that_are_off_or_without_mail_are_unavailable_for_every_address(string? setting, string? value)
    {
        if (setting is null)
        {
            _mailer.IsConfigured = false;
        }
        else
        {
            _policy[setting] = value;
        }

        foreach (var address in new[] { FakeDirectory.JordanRecoveryEmail, "nobody@personal.example" })
        {
            Assert.Equal(RecoveryErrorCodes.Unavailable, (await UsernameAsync(address)).ErrorCode);
        }

        Assert.Equal(0, _directory.EmailLookups);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }
}
