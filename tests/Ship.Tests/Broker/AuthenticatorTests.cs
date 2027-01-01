using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AuthenticatorTests
{
    private const string PortalSession = TestBroker.PortalSession;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeAuthenticatorFiles _files = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FixedAuthenticatorKey _key = new(7);
    private readonly SwitchableTicketKey _ticketKey = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Authenticator:Enabled"] = "true",
    };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IAuthenticatorStore>(_files);
        services.AddSingleton<IAuthenticatorKey>(_key);
        services.AddSingleton<Ship.Broker.Core.Sessions.ITicketKey>(_ticketKey);
    });

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> PasswordSignInAsync(string username = "jordan.langley", string portalSession = PortalSession) =>
        SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, FakeDirectory.Password, portalSession));

    private string CodeFor(byte[] secret, int stepsFromNow = 0) => Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()) + stepsFromNow);

    /// <summary>Sets up an authenticator in My profile, as the portal does, and returns its secret and recovery codes.</summary>
    private async Task<(byte[] Secret, IReadOnlyList<string> Codes)> SetUpAsync(SessionRequest session)
    {
        var setup = (await SendAsync(AuthenticatorOperations.BeginSetup, session)).PayloadAs<AuthenticatorSetup>()!;
        var secret = Base32.Decode(setup.Secret)!;
        var saved = await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, CodeFor(secret)));
        Assert.True(saved.Success, saved.ErrorMessage);
        // The code used to confirm can't be used again, so later steps use the next one.
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        return (secret, saved.PayloadAs<AuthenticatorSaved>()!.RecoveryCodes);
    }

    private async Task<(byte[] Secret, IReadOnlyList<string> Codes)> EnrollJordanAsync() => await SetUpAsync(await Broker.SignInAsync(_time));

    [Theory]
    [InlineData("false", null, true)]
    [InlineData("true", "Off", true)]
    [InlineData("true", null, false)]
    [InlineData("true", "RequiredForEveryone", false)]
    public async Task An_Authenticator_section_that_cant_be_used_stops_sign_in_only_when_it_may_ask_for_a_code(string enabled, string? signIn, bool signsIn)
    {
        // The name shown in the app can't contain a colon, which breaks the section's rules, so none of it applies.
        _policy["Authenticator:Enabled"] = enabled;
        _policy["Authenticator:Issuer"] = "SHIP: Example";
        if (signIn is not null)
        {
            _policy["Authenticator:SignIn"] = signIn;
        }

        var response = await PasswordSignInAsync();

        if (signsIn)
        {
            Assert.True(response.Success, response.ErrorMessage);
            Assert.NotEmpty(response.PayloadAs<SignInResult>()!.Ticket);
        }
        else
        {
            Assert.Equal(AuthenticatorErrorCodes.Unavailable, response.ErrorCode);
            Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1221);
        }
    }

    [Fact]
    public async Task A_policy_json_that_cant_be_read_refuses_sign_in_since_it_may_ask_for_a_code()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("{ not json");
        var broker = TestBroker.Create(_directory, _time, logs: _logs, policyFile: file);

        var response = await broker.SendAsync(_time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession));

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, response.ErrorCode);
    }

    [Theory]
    [InlineData("""{ "Authenticator": { "Enabled": null, "SignIn": "RequiredForEveryone" } }""")]
    [InlineData("""{ "Authenticator": { "Enabled": { "Value": true } } }""")]
    [InlineData("""{ "Authenticator": { "Enabled": [ true ] } }""")]
    [InlineData("""{ "Authenticator": { "Enabled": true, "SignIn": null } }""")]
    [InlineData("""{ "Authenticator": null }""")]
    [InlineData("""{ "Authenticator": [ { "Enabled": true, "SignIn": "RequiredForEveryone" } ] }""")]
    [InlineData("""{ "Authenticator": [ ] }""")]
    [InlineData("""{ "Authenticator": "on" }""")]
    [InlineData("""{ "Authenticator": 1 }""")]
    [InlineData("""{ "Authenticator": { "0": { "Enabled": true } } }""")]
    public async Task An_Authenticator_section_written_with_values_that_arent_values_refuses_sign_in(string json)
    {
        var broker = TestBroker.Create(_directory, _time, logs: _logs, policyFile: new Ship.Broker.Core.Settings.InMemoryPolicyFile(json));

        var response = await broker.SendAsync(_time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession));

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1221);
    }

    // RFC 6238 appendix B, SHA1 with the 20-byte ASCII secret, 8 digits.
    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1111111111, "14050471")]
    [InlineData(1234567890, "89005924")]
    [InlineData(2000000000, "69279037")]
    [InlineData(20000000000, "65353130")]
    public void Codes_match_the_rfc_6238_test_vectors(long unixTime, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");

        Assert.Equal(expected, Totp.Compute(secret, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixTime)), digits: 8));
    }

    [Fact]
    public void Codes_match_a_common_authenticator_app_and_allow_one_step_of_clock_skew()
    {
        // JBSWY3DPEHPK3PXP is the usual example secret; 324550 was computed independently for this time.
        var secret = Base32.Decode("jbsw y3dp ehpk 3pxp")!;
        var now = DateTimeOffset.FromUnixTimeSeconds(1700000000);

        Assert.Equal("JBSWY3DPEHPK3PXP", Base32.Encode(secret));
        Assert.Equal("324550", Totp.Compute(secret, Totp.StepAt(now)));
        Assert.Equal(Totp.StepAt(now), Totp.Match(secret, "324550", now));
        Assert.NotNull(Totp.Match(secret, "324550", now.AddSeconds(30)));
        Assert.Null(Totp.Match(secret, "324550", now.AddSeconds(90)));
        Assert.Null(Totp.Match(secret, "32455", now));
        Assert.Null(Base32.Decode("JBSWY3DPEHPK3PX1"));
    }

    [Fact]
    public void Pwm_recovery_codes_are_hashed_like_pwm()
    {
        // Computed independently: SHA1 applied 1000 times to salt + code, then base64.
        var how = new PwmRecoveryHash("abcdefghijklmnopqrstuvwxyz012345", "SHA1", 1000);

        Assert.Equal("JqLTA1ueHfnecuXqfIMv5e2GIVw=", PwmOtpFormat.Hash("12345678", how));
        Assert.Equal("JqLTA1ueHfnecuXqfIMv5e2GIVw=", PwmOtpFormat.Hash(" 12345678 ", how));
        // With no rounds, PWM's hash is the base64 of the code itself.
        Assert.Equal("ODc2NTQzMjE=", PwmOtpFormat.Hash("87654321", new PwmRecoveryHash(null, null, 0)));
    }

    [Fact]
    public void Pwm_json_is_read_like_pwm_reads_it()
    {
        const string json = """
            {"timestamp":"2024-05-01T10:20:30Z","identifier":"jordan@example.test","secret":"JBSWY3DPEHPK3PXP",
             "recoveryCodes":[{"hashCode":"JqLTA1ueHfnecuXqfIMv5e2GIVw=","used":false},{"hashCode":"x","used":true}],
             "recoveryInfo":{"salt":"abcdefghijklmnopqrstuvwxyz012345","hashMethod":"SHA1","hashCount":1000},
             "attemptCount":0,"type":"TOTP","version":"1"}
            """;

        var record = PwmOtpFormat.Read(json)!;

        Assert.Equal(OtpFormat.Pwm, record.Format);
        Assert.Equal("JBSWY3DPEHPK3PXP", Base32.Encode(record.Secret));
        Assert.Equal(new DateTimeOffset(2024, 5, 1, 10, 20, 30, TimeSpan.Zero), record.CreatedAt);
        Assert.Equal(1, record.RecoveryCodesLeft);
        Assert.True(PwmOtpFormat.Matches(record.RecoveryCodes[0], "12345678", record.PwmHash));
        Assert.False(PwmOtpFormat.Matches(record.RecoveryCodes[0], "12345679", record.PwmHash));
    }

    [Theory]
    [InlineData("otpauth://totp/jordan@example.test?secret=JBSWY3DPEHPK3PXP", 0)]
    [InlineData("JBSWY3DPEHPK3PXP\n\" TOTP_AUTH\n12345678\n87654321\n", 2)]
    [InlineData("JBSWY3DPEHPK3PXP", 0)]
    public void Pwms_other_formats_are_read_too(string value, int recoveryCodes)
    {
        var record = PwmOtpFormat.Read(value)!;

        Assert.Equal("JBSWY3DPEHPK3PXP", Base32.Encode(record.Secret));
        Assert.Equal(recoveryCodes, record.RecoveryCodesLeft);
    }

    [Theory]
    [InlineData("""{"secret":"JBSWY3DPEHPK3PXP","type":"HOTP"}""")]
    [InlineData("""{"identifier":"jordan"}""")]
    [InlineData("otpauth://hotp/jordan?secret=JBSWY3DPEHPK3PXP")]
    public void Pwm_values_ship_cant_use_are_refused_rather_than_guessed_at(string value)
    {
        Assert.Throws<FormatException>(() => PwmOtpFormat.Read(value));
    }

    [Fact]
    public void What_ship_writes_in_pwms_format_reads_back_with_pwms_own_rules()
    {
        var how = new PwmRecoveryHash("abcdefghijklmnopqrstuvwxyz012345", "SHA1", 1000);
        var record = new AuthenticatorRecord(Base32.Decode("JBSWY3DPEHPK3PXP")!, new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            [new StoredRecoveryCode(PwmOtpFormat.Hash("12345678", how), false)], OtpFormat.Pwm, how);

        var json = PwmOtpFormat.Write(record, "jordan@example.test", DateTimeOffset.UnixEpoch);
        var root = JsonElement.Parse(json);

        Assert.Equal(["timestamp", "identifier", "secret", "recoveryCodes", "recoveryInfo", "attemptCount", "type", "version"],
            root.EnumerateObject().Select(property => property.Name));
        Assert.Equal("2026-01-02T03:04:05Z", root.GetProperty("timestamp").GetString());
        Assert.Equal("TOTP", root.GetProperty("type").GetString());
        Assert.Equal("JqLTA1ueHfnecuXqfIMv5e2GIVw=", root.GetProperty("recoveryCodes")[0].GetProperty("hashCode").GetString());
        Assert.Equal(1000, root.GetProperty("recoveryInfo").GetProperty("hashCount").GetInt32());
        var back = PwmOtpFormat.Read(json)!;
        Assert.True(PwmOtpFormat.Matches(back.RecoveryCodes[0], "12345678", back.PwmHash));
    }

    [Fact]
    public void Ships_format_is_encrypted_and_bound_to_the_account()
    {
        var secret = Authenticators.NewSecret();
        var record = new AuthenticatorRecord(secret, DateTimeOffset.UnixEpoch, [new StoredRecoveryCode("h", false)], OtpFormat.Ship);

        var value = ShipOtpFormat.Write(record, FakeDirectory.Jordan.Sid, _key.Value.Span);

        Assert.StartsWith(ShipOtpFormat.Prefix, value, StringComparison.Ordinal);
        Assert.DoesNotContain(Base32.Encode(secret), value, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(secret), value, StringComparison.Ordinal);
        Assert.Equal(secret, ShipOtpFormat.Read(value, FakeDirectory.Jordan.Sid, _key.Value.Span).Secret);
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => ShipOtpFormat.Read(value, FakeDirectory.Expired.Sid, _key.Value.Span));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => ShipOtpFormat.Read(value, FakeDirectory.Jordan.Sid, new FixedAuthenticatorKey(8).Value.Span));
    }

    [Fact]
    public async Task Setting_up_needs_a_code_from_the_new_secret_and_returns_recovery_codes_once()
    {
        var session = await Broker.SignInAsync(_time);
        var setup = (await SendAsync(AuthenticatorOperations.BeginSetup, session)).PayloadAs<AuthenticatorSetup>()!;
        var secret = Base32.Decode(setup.Secret)!;

        var wrong = await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, "000000"));
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, wrong.ErrorCode);
        Assert.Empty(_files.Files);

        var saved = (await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, CodeFor(secret)))).PayloadAs<AuthenticatorSaved>()!;

        Assert.StartsWith("otpauth://totp/SHIP:jordan.langley%40example.test?secret=" + setup.Secret, setup.OtpAuthUri, StringComparison.Ordinal);
        Assert.Equal(10, saved.RecoveryCodes.Count);
        Assert.Equal(10, saved.RecoveryCodes.Distinct().Count());
        Assert.True(saved.Status is { IsSet: true, RecoveryCodesLeft: 10 });
        var stored = _files.Files[FakeDirectory.Jordan.Sid];
        Assert.DoesNotContain(setup.Secret, stored, StringComparison.Ordinal);
        Assert.All(saved.RecoveryCodes, code => Assert.DoesNotContain(code.Replace("-", string.Empty, StringComparison.Ordinal), stored, StringComparison.Ordinal));
        Assert.DoesNotContain(setup.Secret, setup.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(saved.RecoveryCodes[0], saved.ToString(), StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1203);
        // The setup is used up: confirming again needs a new one.
        Assert.Equal(AuthenticatorErrorCodes.SetupExpired,
            (await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, CodeFor(secret, 1)))).ErrorCode);
    }

    [Fact]
    public async Task Changes_need_a_recent_sign_in()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AuthenticatorErrorCodes.ReauthenticationRequired, (await SendAsync(AuthenticatorOperations.BeginSetup, session)).ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.ReauthenticationRequired, (await SendAsync(AuthenticatorOperations.Remove, session)).ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.ReauthenticationRequired, (await SendAsync(AuthenticatorOperations.NewRecoveryCodes, session)).ErrorCode);
        Assert.Null((await SendAsync(AuthenticatorOperations.Mine, session)).PayloadAs<AuthenticatorStatus>()!.RecentSignInUntil);
    }

    [Fact]
    public async Task A_step_up_takes_one_current_code_from_the_own_app_or_an_unused_recovery_code()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.Equal(AuthenticatorErrorCodes.Unavailable,
            (await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: "123456"))).ErrorCode);
        var (secret, codes) = await SetUpAsync(session);
        var code = CodeFor(secret);

        var right = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: code));
        var again = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: code));
        var recovery = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: codes[0]));
        var used = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: codes[0]));
        var wrong = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: "000000"));
        var stranger = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(new SessionRequest("not-a-ticket", PortalSession), Code: CodeFor(secret, 1)));

        Assert.True(right.Success, right.ErrorMessage);
        Assert.Equal(_time.GetUtcNow(), right.PayloadAs<AuthenticatorStepUpResult>()!.CheckedAt);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, again.ErrorCode);
        Assert.True(recovery.Success, recovery.ErrorMessage);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, used.ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, wrong.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, stranger.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1225);
        // None set up yet, then used again, a used recovery code, and a wrong one.
        Assert.Equal(4, _logs.GetSnapshot().Count(record => record.Id.Id == 1226));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(code, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_step_up_takes_the_password_only_from_someone_without_an_authenticator_app()
    {
        var session = await Broker.SignInAsync(_time);

        var right = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password));
        var wrong = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: "not-the-password"));
        var both = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: "123456", Password: FakeDirectory.Password));
        var neither = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session));
        await SetUpAsync(session);
        var withApp = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password));

        Assert.True(right.Success, right.ErrorMessage);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, wrong.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, both.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, neither.ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, withApp.ErrorCode);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(FakeDirectory.Password, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_step_up_password_isnt_enough_while_the_authenticator_settings_cant_be_used()
    {
        _policy["Authenticator:Enabled"] = "false";
        _policy["Authenticator:Issuer"] = "SHIP: Example";
        var session = await Broker.SignInAsync(_time);

        var refused = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password));

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, refused.ErrorCode);
    }

    [Fact]
    public async Task Wrong_step_up_codes_count_towards_the_sign_in_pause()
    {
        _policy["Authenticator:MaxWrongCodes"] = "3";
        var session = await Broker.SignInAsync(_time);
        var (secret, _) = await SetUpAsync(session);
        for (var i = 0; i < 3; i++)
        {
            await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: "000000"));
        }

        var paused = await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Code: CodeFor(secret)));

        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, paused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1207);
    }

    [Fact]
    public async Task Once_set_up_signing_in_asks_for_a_code_and_each_code_works_once()
    {
        var (secret, _) = await EnrollJordanAsync();

        var first = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        Assert.Empty(first.Ticket);
        Assert.False(first.SecondFactor!.SetupRequired);
        Assert.DoesNotContain(first.SecondFactor.Token, first.ToString(), StringComparison.Ordinal);

        var code = CodeFor(secret);
        var finished = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(first.SecondFactor.Token, PortalSession, code));
        var ticket = finished.PayloadAs<SignInResult>()!;
        Assert.NotEmpty(ticket.Ticket);
        Assert.Null(ticket.SecondFactor);
        Assert.True((await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(ticket.Ticket, PortalSession))).Success);

        // The challenge is finished, and the same code doesn't open another sign-in.
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(first.SecondFactor.Token, PortalSession, code))).ErrorCode);
        var second = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(second.SecondFactor!.Token, PortalSession, code))).ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1201);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1202 && record.Message.Contains("already used", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_ticket_records_the_code_as_a_second_factor_and_when_it_was_given()
    {
        var passwordOnly = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        Assert.Equal(["pwd"], passwordOnly.Amr);
        Assert.Null(passwordOnly.MfaAt);
        var (secret, _) = await EnrollJordanAsync();

        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        _time.Advance(TimeSpan.FromSeconds(20));
        var finished = (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, CodeFor(secret)))).PayloadAs<SignInResult>()!;

        Assert.Equal(["pwd", "otp", "mfa"], finished.Amr);
        Assert.Equal(_time.GetUtcNow(), finished.MfaAt);
    }

    [Fact]
    public async Task A_ticket_key_that_cant_be_read_refuses_before_the_code_is_used_up()
    {
        var (_, codes) = await EnrollJordanAsync();
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;

        _ticketKey.Unavailable = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, codes[0])));
        _ticketKey.Unavailable = false;
        var finished = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, codes[0]));

        Assert.True(finished.Success, finished.ErrorMessage);
    }

    [Fact]
    public async Task A_recovery_code_finishes_a_sign_in_once()
    {
        var (_, codes) = await EnrollJordanAsync();

        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var used = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, codes[3].ToUpperInvariant()));
        var again = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var reused = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(again, PortalSession, codes[3]));

        Assert.NotEmpty(used.PayloadAs<SignInResult>()!.Ticket);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, reused.ErrorCode);
        var session = new SessionRequest(used.PayloadAs<SignInResult>()!.Ticket, PortalSession);
        Assert.Equal(9, (await SendAsync(AuthenticatorOperations.Mine, session)).PayloadAs<AuthenticatorStatus>()!.RecoveryCodesLeft);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1209 && record.Message.Contains("9 recovery codes", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_challenge_only_works_for_the_browser_session_that_signed_in()
    {
        var (secret, _) = await EnrollJordanAsync();
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;

        var stolen = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, "another-portal-session-0001", CodeFor(secret)));

        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired, stolen.ErrorCode);
    }

    [Fact]
    public async Task Wrong_codes_pause_the_account_and_end_the_challenge()
    {
        var (secret, _) = await EnrollJordanAsync();
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;

        var answers = new List<string?>();
        for (var i = 0; i < SignInChallenges.MaxAttempts; i++)
        {
            answers.Add((await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, "000000"))).ErrorCode);
        }

        var fresh = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var right = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(fresh, PortalSession, CodeFor(secret)));

        Assert.Equal([.. Enumerable.Repeat(AuthenticatorErrorCodes.InvalidCode, 4), AuthenticatorErrorCodes.ChallengeExpired], answers);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, right.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1207);

        _time.Advance(TimeSpan.FromMinutes(16));
        fresh = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        Assert.True((await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(fresh, PortalSession, CodeFor(secret)))).Success);
    }

    [Fact]
    public async Task Without_one_set_up_signing_in_needs_no_code_unless_the_policy_requires_one()
    {
        var plain = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        Assert.NotEmpty(plain.Ticket);
        Assert.Null(plain.SecondFactor);
    }

    [Fact]
    public async Task Required_for_admins_asks_admins_to_set_one_up_after_the_deadline_and_leaves_others_alone()
    {
        _policy["Authenticator:SignIn"] = "RequiredForAdmins";
        _policy["Authenticator:EnrollmentDeadline"] = "2026-12-17";
        _directory.Add("1300", "jane.doe", "jane@personal.example");

        // Until the end of the deadline day (the clock says 2026-12-17 12:00 UTC), admins still sign in without one.
        var during = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        Assert.NotEmpty(during.Ticket);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1210);
        var status = (await SendAsync(AuthenticatorOperations.Mine, new SessionRequest(during.Ticket, PortalSession))).PayloadAs<AuthenticatorStatus>()!;
        Assert.True(status.Required);
        Assert.Equal(new DateTimeOffset(2026, 12, 18, 0, 0, 0, TimeSpan.Zero), status.RequiredFrom);

        _time.Advance(TimeSpan.FromHours(13));
        var after = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!;
        var jane = (await PasswordSignInAsync("jane.doe")).PayloadAs<SignInResult>()!;

        Assert.True(after.SecondFactor!.SetupRequired);
        Assert.Empty(after.Ticket);
        Assert.NotEmpty(jane.Ticket);
    }

    [Fact]
    public async Task Protected_accounts_count_as_admins()
    {
        _policy["Authenticator:SignIn"] = "RequiredForAdmins";
        _directory.Add("1201", "dana.admin", "dana@personal.example", adminCount: 1, groups: [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);

        var dana = (await PasswordSignInAsync("dana.admin")).PayloadAs<SignInResult>()!;

        Assert.True(dana.SecondFactor!.SetupRequired);
    }

    [Fact]
    public async Task Setting_up_while_signing_in_stores_it_and_finishes_with_recovery_codes()
    {
        _policy["Authenticator:SignIn"] = "RequiredForEveryone";
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!;
        Assert.True(challenge.SetupRequired);

        var setup = (await SendAsync(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(challenge.Token, PortalSession))).PayloadAs<AuthenticatorSetup>()!;
        var again = (await SendAsync(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(challenge.Token, PortalSession))).PayloadAs<AuthenticatorSetup>()!;
        var secret = Base32.Decode(setup.Secret)!;
        var finished = (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge.Token, PortalSession, CodeFor(secret)))).PayloadAs<SignInResult>()!;

        Assert.Equal(setup.Secret, again.Secret);
        Assert.NotEmpty(finished.Ticket);
        Assert.True(finished.AuthenticatorConfirmed);
        Assert.Equal(10, finished.RecoveryCodes!.Count);
        Assert.True(_files.Files.ContainsKey(FakeDirectory.Jordan.Sid));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1211);
        // From now on signing in asks for a code from it.
        Assert.False((await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.SetupRequired);
    }

    [Fact]
    public async Task A_code_sent_before_the_set_up_started_is_one_refused_attempt()
    {
        _policy["Authenticator:SignIn"] = "RequiredForEveryone";
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!;

        var refused = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge.Token, PortalSession, "123456"));

        Assert.Equal(AuthenticatorErrorCodes.InvalidCode, refused.ErrorCode);
        // The usage report counts each 1202 as a refused sign-in.
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 1202);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("RequiredForEveryone")]
    public async Task An_authenticator_the_portal_saw_but_the_broker_lost_refuses_the_sign_in(string? signIn)
    {
        if (signIn is not null)
        {
            _policy["Authenticator:SignIn"] = signIn;
        }

        // Nothing is stored for Jordan (the broker's data folder was rebuilt), but the portal saw his authenticator.
        static RememberedEnrollments Remembered(params string[] sids) => new([.. sids.Select(RememberedEnrollments.Hash)]);
        // Signed in by another name than the one the portal saw: the broker checks the account it resolved.
        var lost = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley@example.test", FakeDirectory.Password, PortalSession, Remembered(FakeDirectory.Jordan.Sid)));
        var notHis = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession, Remembered("S-1-5-21-100-200-300-9999")));
        var tooManyFlag = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession, new RememberedEnrollments([], TooMany: true)));
        var malformed = await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession, new RememberedEnrollments([FakeDirectory.Jordan.Sid])));

        // Neither a password-only sign-in nor setting up a new app with just the password.
        Assert.Equal(AuthenticatorErrorCodes.Unavailable, lost.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1208);
        var other = notHis.PayloadAs<SignInResult>()!;
        Assert.True(signIn is null ? other.Ticket.Length > 0 : other.SecondFactor!.SetupRequired);
        Assert.Equal(AuthenticatorErrorCodes.Unavailable, tooManyFlag.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, malformed.ErrorCode);
    }

    [Fact]
    public async Task A_key_missing_when_the_broker_starts_is_logged_and_shown_in_settings()
    {
        AuthenticatorKeyCheck? check = null;
        var broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
            services: services =>
            {
                services.AddSingleton<IAuthenticatorStore>(_files);
                services.AddSingleton<IAuthenticatorKey>(new NotYetCreatedKey());
            },
            built: provider => check = provider.GetRequiredService<AuthenticatorKeyCheck>());
        var session = await broker.SignInAsync(_time);
        async Task<string?> WarningAsync() =>
            (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, AuthenticatorPolicy.SectionName))).PayloadAs<SettingsOverview>()!.Details[0].Warning;

        var before = await WarningAsync();
        check!.AtStart();
        var after = await WarningAsync();

        Assert.Null(before);
        Assert.Contains("reset them in the admin console", after, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1222);
    }

    [Fact]
    public async Task A_set_up_while_signing_in_never_replaces_one_set_up_meanwhile()
    {
        _policy["Authenticator:SignIn"] = "RequiredForEveryone";
        const string OtherSession = "another-portal-session-0001";
        async Task<(string Token, byte[] Secret)> SetupChallengeAsync(string portalSession)
        {
            var challenge = (await PasswordSignInAsync(portalSession: portalSession)).PayloadAs<SignInResult>()!.SecondFactor!;
            Assert.True(challenge.SetupRequired);
            var setup = (await SendAsync(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(challenge.Token, portalSession))).PayloadAs<AuthenticatorSetup>()!;
            return (challenge.Token, Base32.Decode(setup.Secret)!);
        }

        // The owner and someone else with the password both get to set one up; the owner finishes first.
        var (owner, ownerSecret) = await SetupChallengeAsync(PortalSession);
        var (other, otherSecret) = await SetupChallengeAsync(OtherSession);
        var (third, thirdSecret) = await SetupChallengeAsync("third-portal-session-0002");
        Assert.True((await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(owner, PortalSession, CodeFor(ownerSecret)))).Success);
        var stored = _files.Files[FakeDirectory.Jordan.Sid];
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));

        var otherSetup = await SendAsync(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(other, OtherSession));
        var otherVerify = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(other, OtherSession, CodeFor(otherSecret)));

        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired, otherSetup.ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired, otherVerify.ErrorCode);
        Assert.Equal(stored, _files.Files[FakeDirectory.Jordan.Sid]);

        // Even a setup challenge still waiting when one appears some other way (here: written straight to the store) can't replace it.
        _files.Files.Clear();
        var (fourth, fourthSecret) = await SetupChallengeAsync("fourth-portal-session-0003");
        _files.Files[FakeDirectory.Jordan.Sid] = stored;
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        var fourthVerify = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(fourth, "fourth-portal-session-0003", CodeFor(fourthSecret)));
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired, fourthVerify.ErrorCode);
        Assert.Equal(stored, _files.Files[FakeDirectory.Jordan.Sid]);
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(third, "third-portal-session-0002", CodeFor(thirdSecret)))).ErrorCode);
    }

    [Fact]
    public async Task Confirming_a_set_up_in_my_profile_replaces_only_what_was_stored_when_it_began()
    {
        var first = new SessionRequest((await PasswordSignInAsync()).PayloadAs<SignInResult>()!.Ticket, PortalSession);
        var second = new SessionRequest((await PasswordSignInAsync(portalSession: "another-portal-session-0001")).PayloadAs<SignInResult>()!.Ticket, "another-portal-session-0001");
        var firstSecret = Base32.Decode((await SendAsync(AuthenticatorOperations.BeginSetup, first)).PayloadAs<AuthenticatorSetup>()!.Secret)!;
        var secondSecret = Base32.Decode((await SendAsync(AuthenticatorOperations.BeginSetup, second)).PayloadAs<AuthenticatorSetup>()!.Secret)!;

        Assert.True((await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(first, CodeFor(firstSecret)))).Success);
        var stored = _files.Files[FakeDirectory.Jordan.Sid];
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        var replaced = await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(second, CodeFor(secondSecret)));

        Assert.Equal(AuthenticatorErrorCodes.SetupExpired, replaced.ErrorCode);
        Assert.Equal(stored, _files.Files[FakeDirectory.Jordan.Sid]);
        // Starting again from what's stored now replaces it, as before.
        var again = Base32.Decode((await SendAsync(AuthenticatorOperations.BeginSetup, second)).PayloadAs<AuthenticatorSetup>()!.Secret)!;
        Assert.True((await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(second, CodeFor(again)))).Success);
        Assert.NotEqual(stored, _files.Files[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public void A_set_up_being_confirmed_keeps_its_own_secret_when_it_is_started_again()
    {
        var setups = new PendingSetups(_time);
        var sid = FakeDirectory.Jordan.Sid;
        var begun = setups.Begin(PortalSession, sid, replaces: null)!.Value.Secret;

        var lease = setups.Find(PortalSession, sid)!;
        var restarted = setups.Begin(PortalSession, sid, replaces: null)!.Value.Secret;
        setups.Remove(PortalSession, sid, lease);

        // Starting again wiped the old setup, but not the copy being confirmed, and confirming the old one leaves the new one.
        Assert.Equal(begun, lease.Secret);
        Assert.Contains(lease.Secret, value => value != 0);
        Assert.Equal(restarted, setups.Find(PortalSession, sid)!.Secret);
    }

    [Fact]
    public async Task A_stored_authenticator_that_cant_be_read_refuses_the_sign_in()
    {
        await EnrollJordanAsync();
        _files.Files[FakeDirectory.Jordan.Sid] = ShipOtpFormat.Prefix + "{\"v\":1,\"secret\":\"AAAA\",\"codes\":[]}";

        var refused = await PasswordSignInAsync();

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, refused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1208);

        _files.FailReads = true;
        Assert.Equal(AuthenticatorErrorCodes.Unavailable, (await PasswordSignInAsync()).ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1218);
    }

    [Fact]
    public async Task Removing_is_refused_when_the_policy_requires_one()
    {
        _policy["Authenticator:SignIn"] = "RequiredForAdmins";
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var setup = (await SendAsync(AuthenticatorOperations.SignInSetup, new AuthenticatorChallengeRequest(challenge, PortalSession))).PayloadAs<AuthenticatorSetup>()!;
        var ticket = (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, CodeFor(Base32.Decode(setup.Secret)!)))).PayloadAs<SignInResult>()!.Ticket;

        var refused = await SendAsync(AuthenticatorOperations.Remove, new SessionRequest(ticket, PortalSession));

        Assert.Equal(AuthenticatorErrorCodes.Required, refused.ErrorCode);
        Assert.True(_files.Files.ContainsKey(FakeDirectory.Jordan.Sid));
    }
    [Fact]
    public async Task Users_can_remove_theirs_and_get_new_recovery_codes()
    {
        var session = await Broker.SignInAsync(_time);
        var (_, codes) = await SetUpAsync(session);

        var renewed = (await SendAsync(AuthenticatorOperations.NewRecoveryCodes, session)).PayloadAs<AuthenticatorSaved>()!;
        Assert.Empty(renewed.RecoveryCodes.Intersect(codes));
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, codes[0]))).ErrorCode);

        var removed = (await SendAsync(AuthenticatorOperations.Remove, session)).PayloadAs<AuthenticatorStatus>()!;

        Assert.False(removed.IsSet);
        Assert.Empty(_files.Files);
        Assert.NotEmpty((await PasswordSignInAsync()).PayloadAs<SignInResult>()!.Ticket);
    }

    [Fact]
    public async Task In_an_attribute_the_broker_writes_it_encrypted_on_the_users_own_entry_and_admins_reset_it_as_themselves()
    {
        _policy["Authenticator:Storage"] = "DirectoryAttribute";

        var admin = await Broker.SignInAsync(_time);
        var (secret, _) = await SetUpAsync(admin);
        var value = _directory.AuthenticatorValues[FakeDirectory.Jordan.Sid];
        var ann = FakeDirectory.Ann.Summary;
        _directory.AuthenticatorValues[ann.Sid] = "JBSWY3DPEHPK3PXP";
        var reset = await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, ann.Sid));

        Assert.StartsWith(ShipOtpFormat.Prefix, value, StringComparison.Ordinal);
        Assert.DoesNotContain(Base32.Encode(secret), value, StringComparison.Ordinal);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(["jordan.langley pwmOtpSecret by jordan.langley as Broker", "ann.example pwmOtpSecret by jordan.langley as User"], _directory.AuthenticatorWrites);
    }

    [Fact]
    public async Task Accounts_that_can_write_the_attribute_themselves_are_refused_at_sign_in_whether_or_not_they_have_one()
    {
        // With write access, anyone holding the password could clear or replace the second factor over LDAP.
        _policy["Authenticator:Storage"] = "DirectoryAttribute";
        _directory.MayWriteOwnAuthenticator.Add(FakeDirectory.Jordan.Sid);

        var refused = await PasswordSignInAsync();

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, refused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1212 && record.Message.Contains("pwmOtpSecret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Two_recovery_codes_used_at_once_are_both_marked_used()
    {
        var (_, codes) = await EnrollJordanAsync();
        var first = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var second = (await PasswordSignInAsync("jordan.langley", "portal-session-second-0001")).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        _files.ReadDelay = TimeSpan.FromMilliseconds(50);

        var both = await Task.WhenAll(
            SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(first, PortalSession, codes[0])),
            SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(second, "portal-session-second-0001", codes[1])));

        _files.ReadDelay = TimeSpan.Zero;
        Assert.All(both, response => Assert.True(response.Success, response.ErrorMessage));
        var stored = ShipOtpFormat.Read(_files.Files[FakeDirectory.Jordan.Sid], FakeDirectory.Jordan.Sid, _key.Value.Span);
        Assert.Equal(8, stored.RecoveryCodesLeft);
    }

    [Fact]
    public async Task Pwm_format_writes_what_pwm_reads_and_authenticators_from_pwm_keep_working()
    {
        _policy["Authenticator:Storage"] = "DirectoryAttribute";
        _policy["Authenticator:PwmFormat"] = "true";

        var (secret, codes) = await EnrollJordanAsync();
        var written = PwmOtpFormat.Read(_directory.AuthenticatorValues[FakeDirectory.Jordan.Sid])!;
        Assert.Equal(secret, written.Secret);
        Assert.Equal("jordan.langley@example.test", JsonElement.Parse(_directory.AuthenticatorValues[FakeDirectory.Jordan.Sid]).GetProperty("identifier").GetString());
        // PWM compares what is typed, so the code as shown (with its dash) must match.
        Assert.True(PwmOtpFormat.Matches(written.RecoveryCodes[0], codes[0], written.PwmHash));

        var dashless = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        Assert.True((await SendAsync(AuthenticatorOperations.SignInVerify,
            new AuthenticatorSignInRequest(dashless, PortalSession, codes[1].Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant()))).Success);

        // An authenticator PWM set up (its JSON, a known recovery code) signs in, and using the code keeps PWM's format.
        var how = new PwmRecoveryHash("abcdefghijklmnopqrstuvwxyz012345", "SHA1", 1000);
        _directory.AuthenticatorValues[FakeDirectory.Jordan.Sid] =
            $$"""{"identifier":"jordan","secret":"JBSWY3DPEHPK3PXP","recoveryCodes":[{"hashCode":"{{PwmOtpFormat.Hash("12345678", how)}}","used":false}],"recoveryInfo":{"salt":"{{how.Salt}}","hashMethod":"SHA1","hashCount":1000},"type":"TOTP","version":"1"}""";
        var challenge = (await PasswordSignInAsync()).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var signedIn = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, "12345678"));

        Assert.True(signedIn.Success, signedIn.ErrorMessage);
        var after = PwmOtpFormat.Read(_directory.AuthenticatorValues[FakeDirectory.Jordan.Sid])!;
        Assert.True(after.RecoveryCodes[0].Used);
        Assert.Equal("jordan", JsonElement.Parse(_directory.AuthenticatorValues[FakeDirectory.Jordan.Sid]).GetProperty("identifier").GetString());
    }

    [Theory]
    [InlineData("2027-02-30")]
    [InlineData("tomorrow")]
    public void A_deadline_that_isnt_a_date_is_refused(string deadline)
    {
        var policy = new AuthenticatorPolicy { EnrollmentDeadline = deadline };
        var results = new List<System.ComponentModel.DataAnnotations.ValidationResult>();

        Assert.False(System.ComponentModel.DataAnnotations.Validator.TryValidateObject(policy, new(policy), results, validateAllProperties: true));
    }
}

/// <summary>A key kept in a file that doesn't exist yet, as on a new (or rebuilt) server.</summary>
internal sealed class NotYetCreatedKey : IAuthenticatorKey
{
    public ReadOnlyMemory<byte> Value { get; } = Enumerable.Repeat((byte)9, 32).ToArray();

    public AuthenticatorKeyStatus Status => new(true, null);
}

/// <summary>An authenticator key tests can repeat.</summary>
internal sealed class FixedAuthenticatorKey(byte fill) : IAuthenticatorKey
{
    public ReadOnlyMemory<byte> Value { get; } = Enumerable.Repeat(fill, 32).ToArray();
}
