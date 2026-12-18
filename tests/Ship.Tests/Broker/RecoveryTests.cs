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
        TestBroker.Create(_directory, _time, _floor, _policy, services => services.AddSingleton<IBrokerMailer>(_mailer), _logs);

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

    private async Task<RecoveryVerifyResult> VerifiedAsync(string username = "josh.lovelace")
    {
        var verify = await VerifyAsync(username, await CodeForAsync(username));
        Assert.True(verify.Success, verify.ErrorMessage);
        return verify.PayloadAs<RecoveryVerifyResult>()!;
    }

    [Fact]
    public async Task The_code_goes_to_the_recovery_email_and_leads_to_a_reset_unlock_and_notice()
    {
        var code = await CodeForAsync("Josh.Lovelace@example.test");
        var mail = _mailer.Sent.Single();
        Assert.Equal(FakeDirectory.JoshRecoveryEmail, mail.To);
        Assert.Contains(code, mail.HtmlBody, StringComparison.Ordinal);

        var verify = await VerifyAsync("josh.lovelace", code);
        Assert.True(verify.Success, verify.ErrorMessage);
        var verified = verify.PayloadAs<RecoveryVerifyResult>()!;
        Assert.Equal("josh.lovelace", verified.SamAccountName);
        Assert.Equal(_time.GetUtcNow() + ResetTokenService.Lifetime, verified.ExpiresAt);

        var reset = await ResetAsync(verified.ResetToken);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Josh.Sid]);
        Assert.Contains(FakeDirectory.Josh.Sid, _directory.Unlocked);
        var notice = await _mailer.NextAsync();
        Assert.Equal(FakeDirectory.JoshRecoveryEmail, notice.To);
        Assert.Equal("Your password was reset", notice.Subject);
        Assert.True((await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("josh.lovelace", NewPassword, PortalSession))).Success);
    }

    [Theory]
    [MemberData(nameof(IneligibleUsernames))]
    public async Task Ineligible_accounts_get_the_same_answer_as_an_eligible_one_and_no_code(string username)
    {
        var eligible = await StartAsync("josh.lovelace");
        var response = await StartAsync(username);

        Assert.True(response.Success);
        Assert.Equal(eligible.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync());
        Assert.All(_mailer.Sent, mail => Assert.Equal(FakeDirectory.JoshRecoveryEmail, mail.To));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6002 && record.Message.Contains(username, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_directory_error_on_an_existing_account_gets_the_same_answer_as_an_unknown_one()
    {
        var unknown = await StartAsync("nobody.here");
        _directory.FailRecoveryLookups = true;

        var response = await StartAsync("josh.lovelace");

        Assert.True(response.Success);
        Assert.Equal(unknown.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6012);
    }

    [Theory]
    [InlineData("josh.lovelace")]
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
        var code = await CodeForAsync("josh.lovelace");
        var wrong = code == "00000000" ? "11111111" : "00000000";

        var unknown = await VerifyAsync("nobody.here", code);
        var noCode = await VerifyAsync("elsewhere", code);
        Assert.Equal(RecoveryErrorCodes.InvalidCode, unknown.ErrorCode);
        Assert.Equal(unknown.ErrorMessage, noCode.ErrorMessage);
        for (var i = 0; i < OneTimeCodeService.MaxTries; i++)
        {
            var miss = await VerifyAsync("josh.lovelace", wrong);
            Assert.Equal(RecoveryErrorCodes.InvalidCode, miss.ErrorCode);
            Assert.Equal(unknown.ErrorMessage, miss.ErrorMessage);
        }

        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("josh.lovelace", code)).ErrorCode);
    }

    [Fact]
    public async Task Asking_again_within_a_minute_sends_nothing_and_later_replaces_the_code()
    {
        var first = await CodeForAsync("josh.lovelace");

        Assert.True((await StartAsync("josh.lovelace")).Success);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync());

        _time.Advance(OneTimeCodeService.ResendCooldown);
        var second = await CodeForAsync("josh.lovelace");
        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("josh.lovelace", first)).ErrorCode);
        Assert.True((await VerifyAsync("josh.lovelace", second)).Success);
    }

    [Fact]
    public async Task Repeated_attempts_throttle_the_account_even_with_the_right_code()
    {
        var code = await CodeForAsync("josh.lovelace");
        for (var i = 0; i < OneTimeCodeService.MaxTries; i++)
        {
            await VerifyAsync("josh.lovelace", "99999999");
        }

        _time.Advance(OneTimeCodeService.ResendCooldown);
        code = await CodeForAsync("josh.lovelace");
        for (var i = 0; i < SignInThrottle.MaxAttempts - OneTimeCodeService.MaxTries - 2; i++)
        {
            await VerifyAsync("josh.lovelace", code == "99999999" ? "88888888" : "99999999");
        }

        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("josh.lovelace", code)).ErrorCode);
    }

    [Fact]
    public async Task A_reset_token_works_once()
    {
        var verified = await VerifiedAsync();

        Assert.True((await ResetAsync(verified.ResetToken)).Success);
        var again = await ResetAsync(verified.ResetToken, "Another-Secret-43");

        Assert.Equal(RecoveryErrorCodes.InvalidToken, again.ErrorCode);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Josh.Sid]);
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
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Josh.Sid]);
    }

    [Fact]
    public async Task A_new_password_with_an_embedded_nul_is_refused_instead_of_being_cut_short()
    {
        var verified = await VerifiedAsync();

        var response = await ResetAsync(verified.ResetToken, "Brand-New-Secret-42\0ignored");

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Josh.Sid));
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
        _directory.Recovery[FakeDirectory.Josh.Sid] = (FakeDirectory.JoshRecoveryEmail, 1, [FakeDirectory.DomainUsers]);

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
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync());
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
        var code = await CodeForAsync("josh.lovelace");
        var verify = await VerifyAsync("josh.lovelace", code);
        var token = verify.PayloadAs<RecoveryVerifyResult>()!.ResetToken!;
        Assert.True((await ResetAsync(token, "short")).Success is false);
        Assert.True((await ResetAsync(token)).Success);
        await _mailer.NextAsync();

        var printed = string.Join('\n',
            _logs.GetSnapshot().Select(record => $"{record.Message} {string.Join(' ', record.StructuredState?.Select(pair => pair.Value) ?? [])}"));
        printed += new RecoveryVerifyRequest("josh.lovelace", code, PortalSession).ToString() +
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
        var start = await StartAsync("josh.lovelace");
        var verify = await VerifyAsync("josh.lovelace", "12345678");
        var reset = await ResetAsync("r1.whatever.sig");

        Assert.All([start, verify, reset], response => Assert.Equal(RecoveryErrorCodes.Unavailable, response.ErrorCode));
        Assert.Contains("administrator", start.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }
}
