using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Profile;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class ContactVerificationTests
{
    private const string NewAddress = "jordan@new.example";
    private const string OldAddress = "jordan@personal.example";
    private const string RegistrantAddress = "ann@personal.example";
    private const string OtherSession = "another-portal-session-1234";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Profile:VerifyRecoveryEmail"] = "Required",
        ["Registration:Enabled"] = "true",
        ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
        ["Registration:UpnSuffix"] = "example.test",
        ["Registration:VerifyRecoveryEmail"] = "Required",
    };

    private readonly SwitchableTicketKey _ticketKey = new();
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, policy: _policy, services: services =>
        {
            services.AddSingleton<IBrokerMailer>(_mailer);
            services.AddSingleton<Ship.Broker.Core.Sessions.ITicketKey>(_ticketKey);
        }, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object? payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> SendProfileCodeAsync(SessionRequest session, string address = NewAddress) =>
        SendAsync(ContactVerificationOperations.SendProfileCode, new ContactCodeRequest(session, ProfileAttributes.RecoveryEmail, address));

    private Task<BrokerResponse> ConfirmProfileAsync(SessionRequest session, string code, string address = NewAddress) =>
        SendAsync(ContactVerificationOperations.ConfirmProfile, new ContactConfirmRequest(session, ProfileAttributes.RecoveryEmail, address, code));

    private Task<BrokerResponse> SendRegistrationCodeAsync(string address = RegistrantAddress, string session = TestBroker.PortalSession) =>
        SendAsync(ContactVerificationOperations.SendRegistrationCode, new RegistrationCodeRequest(address, session));

    private Task<BrokerResponse> ConfirmRegistrationAsync(string code, string address = RegistrantAddress, string session = TestBroker.PortalSession) =>
        SendAsync(ContactVerificationOperations.ConfirmRegistration, new RegistrationConfirmRequest(address, code, session));

    private static RegistrationRequest Ann(string? proof, string? session = TestBroker.PortalSession, string password = "Str0ng-Passw0rd!", string surname = "Smith") => new(
        "Ann", null, surname, RegistrantAddress, "(555) 123-4567", "123 Pine St", "Springfield", "IL", "62701", "US", password, proof, session);

    private async Task<string> RegistrationProofAsync()
    {
        Assert.True((await SendRegistrationCodeAsync()).Success);
        var confirmed = await ConfirmRegistrationAsync(FakeMailer.CodeIn(await _mailer.NextAsync()));
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        return confirmed.PayloadAs<RegistrationEmailProof>()!.Proof;
    }

    [Fact]
    public async Task A_ticket_key_that_cant_be_read_refuses_before_the_registration_code_is_used_up()
    {
        Assert.True((await SendRegistrationCodeAsync()).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());

        _ticketKey.Unavailable = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => ConfirmRegistrationAsync(code));
        _ticketKey.Unavailable = false;
        var confirmed = await ConfirmRegistrationAsync(code);

        Assert.True(confirmed.Success, confirmed.ErrorMessage);
    }

    [Fact]
    public async Task A_new_recovery_email_is_saved_only_after_the_code_sent_to_it_comes_back_and_the_old_address_is_told()
    {
        var session = await Broker.SignInAsync(_time);

        var options = (await SendAsync(ProfileOperations.GetOptions, session)).PayloadAs<ProfileEditingOptions>()!;
        var direct = await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = NewAddress }));
        var sent = await SendProfileCodeAsync(session, $"  {NewAddress} ");
        var mail = await _mailer.NextAsync();

        Assert.True(options.VerifiesRecoveryEmail);
        Assert.Equal(ProfileErrorCodes.VerificationRequired, direct.ErrorCode);
        Assert.Equal(new ContactCodeSent(NewAddress, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime), sent.PayloadAs<ContactCodeSent>());
        Assert.Equal(NewAddress, mail.To);
        Assert.Empty(_directory.WriteAttempts);

        var code = FakeMailer.CodeIn(mail);
        var confirmed = await ConfirmProfileAsync(session, code);
        var notice = await _mailer.NextAsync();
        var again = await ConfirmProfileAsync(session, code);

        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        Assert.Equal(NewAddress, _directory.Written(FakeDirectory.Jordan, "otherMailbox")!.Text);
        Assert.Equal(WriteAs.User, Assert.Single(_directory.WriteAttempts).WriteAs);
        Assert.Equal(OldAddress, notice.To);
        Assert.Contains("j***@new.example", notice.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain(NewAddress, notice.TextBody, StringComparison.Ordinal);
        Assert.Equal(ContactVerificationErrorCodes.InvalidCode, again.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5104);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(code, StringComparison.Ordinal) || record.Message.Contains(NewAddress, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_code_only_works_for_the_address_it_was_sent_to_and_not_after_it_expires()
    {
        var session = await Broker.SignInAsync(_time);
        await SendProfileCodeAsync(session);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());

        var otherAddress = await ConfirmProfileAsync(session, code, "attacker@evil.example");
        _time.Advance(OneTimeCodeService.Lifetime);
        var expired = await ConfirmProfileAsync(session, code);

        Assert.Equal(ContactVerificationErrorCodes.InvalidCode, otherAddress.ErrorCode);
        Assert.Equal(ContactVerificationErrorCodes.InvalidCode, expired.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Theory]
    [InlineData("jordan@example.test")]
    [InlineData("Someone.Else@EXAMPLE.test")]
    public async Task A_recovery_email_at_the_accounts_own_domain_is_refused_before_any_code(string address)
    {
        Assert.EndsWith("@example.test", FakeDirectory.Jordan.UserPrincipalName, StringComparison.OrdinalIgnoreCase);
        var session = await Broker.SignInAsync(_time);

        var sent = await SendProfileCodeAsync(session, address);
        var confirmed = await ConfirmProfileAsync(session, "12345678", address);

        Assert.Equal(ProfileErrorCodes.InvalidValue, sent.ErrorCode);
        Assert.Equal(ProfileErrorCodes.InvalidValue, confirmed.ErrorCode);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task Removing_the_recovery_email_needs_no_code_but_still_tells_the_old_address()
    {
        var session = await Broker.SignInAsync(_time);

        var cleared = await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = "" }));
        var notice = await _mailer.NextAsync();

        Assert.True(cleared.Success, cleared.ErrorMessage);
        Assert.True(_directory.Written(FakeDirectory.Jordan, "otherMailbox")!.Clears);
        Assert.Equal((OldAddress, "Your recovery email was removed"), (notice.To, notice.Subject));
    }

    [Fact]
    public async Task With_verification_off_a_change_is_saved_directly_and_the_notice_can_be_turned_off()
    {
        _policy["Profile:VerifyRecoveryEmail"] = "Off";
        _policy["Profile:NotifyPreviousRecoveryEmail"] = "false";
        var session = await Broker.SignInAsync(_time);

        var options = (await SendAsync(ProfileOperations.GetOptions, session)).PayloadAs<ProfileEditingOptions>()!;
        var saved = await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = NewAddress }));

        Assert.False(options.VerifiesRecoveryEmail);
        Assert.True(saved.Success, saved.ErrorMessage);
        Assert.Equal(NewAddress, _directory.Written(FakeDirectory.Jordan, "otherMailbox")!.Text);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }

    [Fact]
    public async Task An_old_sign_in_cant_change_remove_or_confirm_the_recovery_email()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SendProfileCodeAsync(session)).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        _time.Advance(TimeSpan.FromMinutes(16));

        var confirmed = await ConfirmProfileAsync(session, code);
        var sent = await SendProfileCodeAsync(session, "other@new.example");
        var cleared = await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = "" }));

        Assert.Equal(ProfileErrorCodes.ReauthenticationRequired, confirmed.ErrorCode);
        Assert.Equal(ProfileErrorCodes.ReauthenticationRequired, sent.ErrorCode);
        Assert.Equal(ProfileErrorCodes.ReauthenticationRequired, cleared.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync()); // Only the code sent while the sign-in was recent.
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5007);
    }

    [Fact]
    public async Task Codes_are_limited_per_address_and_per_account()
    {
        var session = await Broker.SignInAsync(_time);
        var responses = new List<BrokerResponse>();
        for (var i = 0; i <= ContactCodeThrottle.PerAddress; i++)
        {
            responses.Add(await SendProfileCodeAsync(session));
            _time.Advance(OneTimeCodeService.ResendCooldown);
        }

        Assert.All(responses[..^1], response => Assert.True(response.Success, response.ErrorMessage));
        Assert.Equal(BrokerErrorCodes.Throttled, responses[^1].ErrorCode);

        // The address budget is used up, but the account still has some left for other addresses, then none.
        var remaining = ContactCodeThrottle.PerAccount - ContactCodeThrottle.PerAddress;
        for (var i = 0; i < remaining; i++)
        {
            // Another address is another change, which asks again under "Every time": sign in again for it.
            Assert.True((await SendProfileCodeAsync(await Broker.SignInAsync(_time), $"jordan{i}@new.example")).Success);
            _time.Advance(OneTimeCodeService.ResendCooldown);
        }

        Assert.Equal(BrokerErrorCodes.Throttled, (await SendProfileCodeAsync(await Broker.SignInAsync(_time), "jordan.last@new.example")).ErrorCode);
        _time.Advance(ContactCodeThrottle.Window);
        // The hour is longer than a sign-in stays recent.
        Assert.True((await SendProfileCodeAsync(await Broker.SignInAsync(_time), "jordan.last@new.example")).Success);
    }

    [Fact]
    public async Task Asking_again_too_soon_uses_no_budget_and_a_corrected_address_gets_its_code_at_once()
    {
        const string typo = "jordan@nwe.example";
        var session = await Broker.SignInAsync(_time);

        Assert.True((await SendProfileCodeAsync(session, typo)).Success);
        var typoCode = FakeMailer.CodeIn(await _mailer.NextAsync());
        var tooSoon = new[] { await SendProfileCodeAsync(session, typo), await SendProfileCodeAsync(session, typo) };
        var corrected = await SendProfileCodeAsync(session);
        var replaced = await ConfirmProfileAsync(session, typoCode, typo);

        Assert.All(tooSoon, response => Assert.Equal(BrokerErrorCodes.Throttled, response.ErrorCode));
        Assert.True(corrected.Success, corrected.ErrorMessage);
        Assert.Equal(ContactVerificationErrorCodes.InvalidCode, replaced.ErrorCode);
        for (var i = 1; i < ContactCodeThrottle.PerAddress; i++)
        {
            _time.Advance(OneTimeCodeService.ResendCooldown);
            Assert.True((await SendProfileCodeAsync(session, typo)).Success);
        }
    }

    [Fact]
    public async Task Notices_to_the_old_address_have_an_hourly_limit_but_the_change_is_still_saved()
    {
        _policy["Profile:VerifyRecoveryEmail"] = "Off";
        var session = await Broker.SignInAsync(_time);
        Task<BrokerResponse> SetAsync(string? value) =>
            SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = value }));

        await SetAsync("victim@other.example");
        var cleared = new List<BrokerResponse>();
        for (var i = 0; i <= ContactCodeThrottle.PerAddress; i++)
        {
            cleared.Add(await SetAsync(null));
            await SetAsync("victim@other.example");
        }

        Assert.All(cleared, response => Assert.True(response.Success, response.ErrorMessage));
        Assert.Equal(ContactCodeThrottle.PerAddress, await _mailer.CountAfterSettlingAsync(mail => mail.To == "victim@other.example", ContactCodeThrottle.PerAddress));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5110);
    }

    [Fact]
    public async Task A_code_that_cant_be_mailed_is_dropped_and_the_user_hears_about_it()
    {
        var session = await Broker.SignInAsync(_time);
        _mailer.Failure = new InvalidOperationException("550 mailbox unavailable");

        var failed = await SendProfileCodeAsync(session);
        _mailer.IsConfigured = false;
        var unavailable = await SendProfileCodeAsync(session);

        Assert.Equal(ContactVerificationErrorCodes.SendFailed, failed.ErrorCode);
        Assert.Equal(ContactVerificationErrorCodes.Unavailable, unavailable.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5103);
    }

    [Fact]
    public async Task A_slow_send_that_fails_drops_only_its_own_code_not_one_sent_since()
    {
        var mailer = new FirstSendFailsLater();
        var broker = TestBroker.Create(_directory, _time, policy: _policy, services: services => services.AddSingleton<IBrokerMailer>(mailer), logs: _logs);
        var session = await broker.SignInAsync(_time);

        // The first send hangs at the mail server; meanwhile the user asks again (for the address they meant) and that one arrives.
        var first = broker.SendAsync(_time, ContactVerificationOperations.SendProfileCode, new ContactCodeRequest(session, ProfileAttributes.RecoveryEmail, "typo@new.example"));
        await mailer.FirstStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var second = await broker.SendAsync(_time, ContactVerificationOperations.SendProfileCode, new ContactCodeRequest(session, ProfileAttributes.RecoveryEmail, NewAddress));
        mailer.ReleaseFirst.SetResult();
        var failed = await first;
        var confirmed = await broker.SendAsync(_time, ContactVerificationOperations.ConfirmProfile,
            new ContactConfirmRequest(session, ProfileAttributes.RecoveryEmail, NewAddress, FakeMailer.CodeIn(Assert.Single(mailer.Sent))));

        Assert.True(second.Success, second.ErrorMessage);
        Assert.Equal(ContactVerificationErrorCodes.SendFailed, failed.ErrorCode);
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
    }

    /// <summary>The first message waits until released and then fails; later ones go through at once.</summary>
    private sealed class FirstSendFailsLater : IBrokerMailer
    {
        private int _calls;

        public bool IsConfigured => true;

        public TaskCompletionSource FirstStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource ReleaseFirst { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public System.Collections.Concurrent.ConcurrentQueue<BrokerMail> Sent { get; } = new();

        public async Task SendAsync(BrokerMail mail, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                FirstStarted.SetResult();
                await ReleaseFirst.Task;
                throw new InvalidOperationException("451 try again later");
            }

            Sent.Enqueue(mail);
        }
    }

    [Fact]
    public async Task Registration_needs_a_confirmed_recovery_email_and_the_proof_creates_one_account()
    {
        var settings = (await SendAsync(RegistrationOperations.GetSettings, null)).PayloadAs<RegistrationSettings>()!;
        var unproven = await SendAsync(RegistrationOperations.Register, Ann(null));
        Assert.True(settings.VerifiesRecoveryEmail);
        Assert.Equal(RegistrationErrorCodes.EmailNotVerified, unproven.ErrorCode);
        Assert.Empty(_directory.CreateRequests);

        var proof = await RegistrationProofAsync();
        var otherSession = await SendAsync(RegistrationOperations.Register, Ann(proof, OtherSession));
        var created = await SendAsync(RegistrationOperations.Register, Ann(proof));
        var reused = await SendAsync(RegistrationOperations.Register, Ann(proof, surname: "Jones"));

        Assert.Equal(RegistrationErrorCodes.EmailNotVerified, otherSession.ErrorCode);
        Assert.True(created.Success, created.ErrorMessage);
        Assert.Equal(RegistrantAddress, Assert.Single(_directory.Registered.Values).User.RecoveryEmail);
        Assert.Equal(RegistrationErrorCodes.EmailNotVerified, reused.ErrorCode);
    }

    [Fact]
    public async Task A_proof_is_for_one_address_and_survives_a_rejected_password()
    {
        var proof = await RegistrationProofAsync();

        var otherAddress = await SendAsync(RegistrationOperations.Register, Ann(proof) with { RecoveryEmail = "someone@else.example" });
        var weak = await SendAsync(RegistrationOperations.Register, Ann(proof, password: "short"));
        var created = await SendAsync(RegistrationOperations.Register, Ann(proof));

        Assert.Equal(RegistrationErrorCodes.EmailNotVerified, otherAddress.ErrorCode);
        Assert.Equal(BrokerErrorCodes.PasswordRejected, weak.ErrorCode);
        Assert.True(created.Success, created.ErrorMessage);
    }

    [Fact]
    public async Task Registration_codes_only_work_in_their_session_for_their_address()
    {
        await SendRegistrationCodeAsync();
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());

        var wrongSession = await ConfirmRegistrationAsync(code, session: OtherSession);
        var wrongAddress = await ConfirmRegistrationAsync(code, address: "someone@else.example");
        var wrongCode = await ConfirmRegistrationAsync(code == "00000000" ? "11111111" : "00000000");

        Assert.All([wrongSession, wrongAddress, wrongCode], response =>
        {
            Assert.Equal(ContactVerificationErrorCodes.InvalidCode, response.ErrorCode);
            Assert.Equal(RegistrationContactConfirmOperation.InvalidCodeMessage, response.ErrorMessage);
        });
        Assert.True((await ConfirmRegistrationAsync(code)).Success);
    }

    [Fact]
    public async Task Registration_codes_answer_the_same_whether_or_not_a_limit_held_one_back()
    {
        var answers = new List<BrokerResponse>();
        for (var i = 0; i <= ContactCodeThrottle.PerAddress; i++)
        {
            answers.Add(await SendRegistrationCodeAsync(session: $"portal-session-{i:D16}"));
        }

        Assert.All(answers, answer => Assert.Equal(new ContactCodeSent(RegistrantAddress, 8, OneTimeCodeService.Lifetime), answer.PayloadAs<ContactCodeSent>()));
        Assert.Equal(ContactCodeThrottle.PerAddress, await _mailer.CountAfterSettlingAsync(ContactCodeThrottle.PerAddress));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5112);

        // Asking again at once from the same browser is told to wait whether or not the limit let a code out, so that
        // answer can't be used to learn how often others asked for the address.
        const string session = "portal-session-held-back-0001";
        Assert.True((await SendRegistrationCodeAsync(session: session)).Success);
        Assert.Equal(BrokerErrorCodes.Throttled, (await SendRegistrationCodeAsync(session: session)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.Throttled, (await SendRegistrationCodeAsync(session: "portal-session-0000000000000000")).ErrorCode);
    }

    [Fact]
    public async Task A_registrant_who_fixes_a_typo_gets_a_code_at_once_but_the_same_address_waits_a_minute()
    {
        await SendRegistrationCodeAsync("ann@persnal.example");
        await _mailer.NextAsync();

        var again = await SendRegistrationCodeAsync("ann@persnal.example");
        var corrected = await SendRegistrationCodeAsync();
        var mail = await _mailer.NextAsync();

        Assert.Equal(BrokerErrorCodes.Throttled, again.ErrorCode);
        Assert.True(corrected.Success, corrected.ErrorMessage);
        Assert.Equal(RegistrantAddress, mail.To);
        Assert.True((await ConfirmRegistrationAsync(FakeMailer.CodeIn(mail))).Success);
    }

    [Fact]
    public async Task Without_mail_registration_that_needs_a_confirmed_email_refuses()
    {
        _mailer.IsConfigured = false;

        var sent = await SendRegistrationCodeAsync();
        var created = await SendAsync(RegistrationOperations.Register, Ann(null));

        Assert.Equal(ContactVerificationErrorCodes.Unavailable, sent.ErrorCode);
        Assert.Equal(RegistrationErrorCodes.EmailNotVerified, created.ErrorCode);
        Assert.Empty(_directory.CreateRequests);
    }
}
