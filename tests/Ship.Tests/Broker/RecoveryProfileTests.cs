using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class RecoveryProfileTests
{
    private const string PortalSession = TestBroker.PortalSession;
    private const string OtherSession = "portal-session-9876543210";
    private const string NewPassword = "Brand-New-Secret-42";

    // Questions that aren't in the admin's list, so a test can tell an account's own questions from decoys.
    private static readonly Dictionary<string, string> OwnAnswers = new(StringComparer.Ordinal)
    {
        ["Name of my first teacher?"] = "Mrs Smith",
        ["My grandmother's town?"] = "Ghent",
        ["First concert I went to?"] = "Queen",
    };

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FixedPepper _pepper = new(3);
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Recovery:Enabled"] = "true",
        ["SecurityQuestions:Enabled"] = "true",
    };

    private TimeSpan _floor = TimeSpan.Zero;
    private IAnswerPepper? _answerPepper;
    private IBrokerRequestHandler? _broker;

    public RecoveryProfileTests()
    {
        _directory.Add("1200", "domain.admin", "admin@personal.example", adminCount: 1);
        _directory.Add("1201", "nested.admin", "nested@personal.example", adminCount: 1, groups: [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);
        _directory.Add("1204", "no.answers", "noanswers@personal.example");
        _directory.Add("1207", "switched.off", "off@personal.example", enabled: false);
        _directory.Add("1210", "kid", "kid@personal.example", container: "OU=Kids,DC=example,DC=test");
        _directory.Recovery[FakeDirectory.BuiltInAdministrator.Sid] = ("administrator@personal.example", 1, [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);
        foreach (var sam in new[] { "jordan.langley", "domain.admin", "nested.admin", "switched.off", "kid", "Administrator" })
        {
            Seed(sam);
        }
    }

    private readonly FakeAuthenticatorFiles _authenticators = new();
    private readonly FixedAuthenticatorKey _authenticatorKey = new(5);
    private readonly SwitchableTicketKey _ticketKey = new();
    private SecurityQuestions? _questions;
    private Action<Ship.Broker.Core.Operations.BrokerOperationOptions>? _options;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, _floor, _policy, services =>
    {
        services.AddSingleton<IBrokerMailer>(_mailer);
        services.AddSingleton(_answerPepper ?? _pepper);
        services.AddSingleton<IAuthenticatorStore>(_authenticators);
        services.AddSingleton<IAuthenticatorKey>(_authenticatorKey);
        services.AddSingleton<Ship.Broker.Core.Sessions.ITicketKey>(_ticketKey);
    }, _logs, built: provider => _questions = provider.GetRequiredService<SecurityQuestions>(), options: _options);

    /// <summary>Gives an account an authenticator, as if set up in My profile, and returns its secret.</summary>
    private byte[] Enroll(string sam)
    {
        var sid = _directory.Named(sam).Sid;
        var secret = Authenticators.NewSecret();
        var code = new StoredRecoveryCode(ShipOtpFormat.HashRecoveryCode("abcdefghjk", sid, _authenticatorKey.Value.Span), false);
        _authenticators.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, _time.GetUtcNow(), [code], OtpFormat.Ship), sid, _authenticatorKey.Value.Span);
        return secret;
    }

    private void AuthenticatorOnly()
    {
        _policy["Authenticator:Enabled"] = "true";
        _policy["Recovery:EmailCode"] = "Off";
        _policy["Recovery:Authenticator"] = "Required";
    }

    private string CodeFor(byte[] secret) => Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()));

    private Task<BrokerResponse> AuthenticatorAsync(string username, string code, string session = PortalSession) =>
        SendAsync(RecoveryOperations.Authenticator, new RecoveryAuthenticatorRequest(username, session, code));

    private void Seed(string sam) =>
        _directory.Responses[_directory.Named(sam).Sid] =
            ShipResponseSet.Create([.. OwnAnswers.Select(pair => (pair.Key, false, pair.Value))], true, _time.GetUtcNow(), _pepper, TestBroker.AnswerHashIterations);

    private void QuestionsOnly()
    {
        _policy["Recovery:EmailCode"] = "Off";
        _policy["Recovery:SecurityQuestions"] = "Required";
    }

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> StartAsync(string username) => SendAsync(RecoveryOperations.Start, new RecoveryStartRequest(username, PortalSession));

    private async Task<IReadOnlyList<string>> QuestionsAsync(string username, string session = PortalSession)
    {
        var response = await SendAsync(RecoveryOperations.Questions, new RecoveryQuestionsRequest(username, session));
        Assert.True(response.Success, response.ErrorMessage);
        return [.. response.PayloadAs<RecoveryQuestionsResult>()!.Questions.Select(question => question.Text)];
    }

    private Task<BrokerResponse> AnswerAsync(string username, IEnumerable<string> questions, Func<string, string>? answer = null, string session = PortalSession) =>
        SendAsync(RecoveryOperations.Answer, new RecoveryAnswerRequest(username, session,
            [.. questions.Select(question => new RecoveryAnswer(question, answer?.Invoke(question) ?? OwnAnswers.GetValueOrDefault(question, "no idea")))]));

    private async Task<BrokerResponse> VerifyAsync(string username, string session = PortalSession)
    {
        Assert.True((await SendAsync(RecoveryOperations.Start, new RecoveryStartRequest(username, session))).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        return await SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest(username, code, session));
    }

    private static RecoveryVerifyResult Step(BrokerResponse response)
    {
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<RecoveryVerifyResult>()!;
    }

    private Task<BrokerResponse> ResetAsync(string token, string session = PortalSession) =>
        SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(token, session, NewPassword));

    [Fact]
    public async Task By_default_nothing_changes_for_users_the_code_is_offered_and_questions_are_not()
    {
        var start = (await StartAsync("jordan.langley")).PayloadAs<RecoveryStartResult>()!;
        var questionsFirst = await AnswerAsync("jordan.langley", OwnAnswers.Keys);

        Assert.True(start is { CodeOffered: true, QuestionsOffered: false });
        Assert.Equal(RecoveryStartOperation.StartMessage, start.Message);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, questionsFirst.ErrorCode);
    }

    [Fact]
    public async Task A_questions_only_profile_resets_with_the_users_own_answers_and_sends_no_code()
    {
        QuestionsOnly();

        var start = (await StartAsync("jordan.langley")).PayloadAs<RecoveryStartResult>()!;
        var asked = await QuestionsAsync("jordan.langley");
        var verified = Step(await AnswerAsync("jordan.langley", asked, question => "  " + OwnAnswers[question].ToUpperInvariant()));
        var reset = await ResetAsync(verified.ResetToken!);

        Assert.True(start is { CodeOffered: false, QuestionsOffered: true });
        Assert.Equal(2, asked.Count);
        Assert.All(asked, question => Assert.Contains(question, OwnAnswers.Keys));
        Assert.Equal("jordan.langley", verified.SamAccountName);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.False(reset.PayloadAs<RecoveryResetResult>()!.UpdateQuestions);
        var notice = await _mailer.NextAsync();
        Assert.Equal("Your password was reset", notice.Subject);
        Assert.Contains("security questions", notice.TextBody, StringComparison.Ordinal);
        Assert.Single(_mailer.Sent);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6101);
    }

    [Theory]
    [InlineData("nobody.here")]
    [InlineData("domain.admin")]
    [InlineData("no.answers")]
    [InlineData("switched.off")]
    [InlineData("Administrator")]
    public async Task Questions_for_accounts_that_cant_use_them_are_stable_decoys_and_answers_fail_the_same_way(string username)
    {
        QuestionsOnly();
        var pool = new SecurityQuestionsPolicy().Pool;

        var first = await QuestionsAsync(username);
        var again = await QuestionsAsync(username);
        var decoyAnswer = await AnswerAsync(username, first, _ => "Mrs Smith");
        var realWrong = await AnswerAsync("jordan.langley", await QuestionsAsync("jordan.langley"), _ => "wrong");

        Assert.Equal(2, first.Count);
        Assert.Equal(first, again);
        Assert.All(first, question => Assert.Contains(question, pool));
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, decoyAnswer.ErrorCode);
        Assert.Equal(realWrong.ErrorCode, decoyAnswer.ErrorCode);
        Assert.Equal(realWrong.ErrorMessage, decoyAnswer.ErrorMessage);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6110 && record.Message.Contains("decoys", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(FakeDirectory.DnsDomain, true)] // the AD DNS domain
    [InlineData("example.test", true)] // an alternate UPN suffix, which is also what the accounts' UPNs use
    [InlineData("bogus.invalid", false)] // a suffix the directory doesn't know
    public async Task Comparing_spellings_of_a_name_says_nothing_about_the_account(string suffix, bool sameName)
    {
        QuestionsOnly();

        // Each pair is the same name with and without a suffix: an account with its own questions, one with no answers, and
        // one that doesn't exist. Lookups and decoys share one rule for which suffixes the directory drops, so for every
        // kind of name the pair comes out alike (known suffix) or different (unknown suffix).
        var pairs = new List<bool>();
        foreach (var name in new[] { "jordan.langley", "no.answers", "nobody.here" })
        {
            pairs.Add((await QuestionsAsync(name)).SequenceEqual(await QuestionsAsync($"{name}@{suffix}")));
        }

        Assert.All(pairs, same => Assert.Equal(sameName, same));
        Assert.Equal(await QuestionsAsync("nobody.here"), await QuestionsAsync(@"EXAMPLE\Nobody.Here"));
    }

    [Fact]
    public async Task An_explicit_UPN_wins_over_a_username_with_a_known_suffix()
    {
        // B's UPN is jane@example.test; A's username is jane, so jane@example.test also names A. Like Windows, the UPN wins.
        var b = new DirectoryAccount("S-1-5-21-100-200-300-1400", "jane.doe", "jane@example.test", "Jane Doe", "CN=Jane Doe,CN=Users,DC=example,DC=test", true);
        _directory.Replace(b);
        _directory.Recovery[b.Sid] = ("jane@personal.example", 0, [FakeDirectory.DomainUsers]);
        _directory.Replace(new DirectoryAccount("S-1-5-21-100-200-300-1401", "jane", "jane.a@example.test", "Jane A", "CN=Jane A,CN=Users,DC=example,DC=test", true));
        _directory.Recovery["S-1-5-21-100-200-300-1401"] = ("jane.a@personal.example", 0, [FakeDirectory.DomainUsers]);

        var signIn = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane@example.test", FakeDirectory.Password, PortalSession));
        Assert.True(signIn.Success, signIn.ErrorMessage);
        Assert.Equal("jane.doe", signIn.PayloadAs<SignInResult>()!.Account.SamAccountName);

        Assert.True((await StartAsync("jane@example.test")).Success);
        Assert.Equal("jane@personal.example", (await _mailer.NextAsync()).To);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Unknown_accounts_get_as_many_questions_as_a_real_account_at_the_highest_settings(bool pepperFails)
    {
        // Users write their own questions, so the admin's list can be empty while recovery asks the most it can: 10.
        QuestionsOnly();
        _policy["SecurityQuestions:AllowCustomQuestions"] = "true";
        _policy["SecurityQuestions:QuestionsToSet"] = "10";
        _policy["SecurityQuestions:QuestionsToAsk"] = "10";
        _policy["SecurityQuestions:Questions"] = BrokerPolicy.EmptyList;
        if (pepperFails)
        {
            _answerPepper = new FlakyPepper(_pepper);
        }

        var decoys = await QuestionsAsync("nobody.here");

        Assert.Equal(10, decoys.Count);
        Assert.Equal(10, decoys.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public async Task A_pepper_that_fails_once_is_tried_again_and_the_failure_looks_like_any_other_account()
    {
        QuestionsOnly();
        _answerPepper = new FlakyPepper(_pepper);

        var duringFailure = await QuestionsAsync("jordan.langley");
        var afterwards = await QuestionsAsync("jordan.langley");

        Assert.All(duringFailure, question => Assert.DoesNotContain(question, OwnAnswers.Keys));
        Assert.All(afterwards, question => Assert.Contains(question, OwnAnswers.Keys));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6116);
        Assert.NotNull(Step(await AnswerAsync("jordan.langley", afterwards)).ResetToken);
    }

    private sealed class FlakyPepper(IAnswerPepper inner) : IAnswerPepper
    {
        private int _reads;

        public ReadOnlyMemory<byte> Value =>
            Interlocked.Increment(ref _reads) == 1 ? throw new System.Security.Cryptography.CryptographicException("DPAPI said no.") : inner.Value;
    }

    [Fact]
    public async Task A_profile_asking_for_zero_right_answers_still_needs_one()
    {
        QuestionsOnly();

        Assert.Equal(1, new RecoveryProfile { CorrectAnswersRequired = 0 }.CorrectAnswersNeeded(2));
        // Written into policy.json, it breaks the section's rules, so recovery isn't offered at all.
        _policy["Recovery:CorrectAnswersRequired"] = "0";
        await TestBroker.RefusedForBrokenRulesAsync(() => QuestionsAsync("jordan.langley"));
    }

    [Fact]
    public void Tries_in_flight_count_against_the_wrong_answer_budget()
    {
        var throttle = new QuestionsThrottle(_time);
        var sid = FakeDirectory.Jordan.Sid;

        Assert.True(throttle.TryReserve(sid, 3, TimeSpan.FromMinutes(30), out _));
        Assert.True(throttle.TryReserve(sid, 3, TimeSpan.FromMinutes(30), out _));
        Assert.True(throttle.TryReserve(sid, 3, TimeSpan.FromMinutes(30), out _));
        Assert.False(throttle.TryReserve(sid, 3, TimeSpan.FromMinutes(30), out _));
        Assert.True(throttle.RecordFailure(sid, 3, TimeSpan.FromMinutes(30)));
        Assert.False(throttle.RecordFailure(sid, 3, TimeSpan.FromMinutes(30)));

        _time.Advance(TimeSpan.FromMinutes(30));
        Assert.True(throttle.TryReserve(sid, 3, TimeSpan.FromMinutes(30), out _));
    }

    [Fact]
    public void A_try_given_back_after_its_window_ended_does_not_cancel_a_wrong_try_in_the_next()
    {
        var throttle = new QuestionsThrottle(_time);
        var sid = FakeDirectory.Jordan.Sid;
        var lockout = TimeSpan.FromMinutes(30);

        // Reserved in the first window, given back (the broker was busy) only after it ended.
        Assert.True(throttle.TryReserve(sid, 2, lockout, out var old));
        _time.Advance(lockout);
        Assert.True(throttle.TryReserve(sid, 2, lockout, out var current));
        throttle.Release(sid, old);

        // The new window's wrong try still counts: one more, and answers pause.
        Assert.NotEqual(old, current);
        Assert.True(throttle.TryReserve(sid, 2, lockout, out _));
        Assert.True(throttle.RecordFailure(sid, 2, lockout));
        Assert.False(throttle.TryReserve(sid, 2, lockout, out _));

        // Given back in the window it came from, it does free a try.
        _time.Advance(lockout);
        Assert.True(throttle.TryReserve(sid, 1, lockout, out var fresh));
        throttle.Release(sid, fresh);
        Assert.True(throttle.TryReserve(sid, 1, lockout, out _));
    }

    [Fact]
    public async Task A_failed_account_lookup_looks_like_an_unknown_account_at_every_step()
    {
        QuestionsOnly();
        var unknownStart = await StartAsync("nobody.here");
        _directory.FailRecoveryLookups = true;

        var start = await StartAsync("jordan.langley");
        var asked = await QuestionsAsync("jordan.langley");
        var answered = await AnswerAsync("jordan.langley", OwnAnswers.Keys);

        Assert.Equal(unknownStart.Payload!.Value.GetRawText(), start.Payload!.Value.GetRawText());
        Assert.All(asked, question => Assert.DoesNotContain(question, OwnAnswers.Keys));
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, answered.ErrorCode);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6012);
    }

    [Fact]
    public async Task A_failed_group_lookup_refuses_recovery_instead_of_falling_through_to_another_profile()
    {
        QuestionsOnly();
        _policy["Recovery:Profiles:0:Name"] = "Staff";
        _policy["Recovery:Profiles:0:Groups:0"] = "Domain Users";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
        _directory.FailGroupLookups = true;

        var asked = await QuestionsAsync("jordan.langley");
        var answered = await AnswerAsync("jordan.langley", OwnAnswers.Keys);

        Assert.All(asked, question => Assert.DoesNotContain(question, OwnAnswers.Keys));
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, answered.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6115);
    }

    [Fact]
    public async Task Answers_that_cant_be_read_count_as_not_set_up()
    {
        _policy["Recovery:SecurityQuestions"] = "Required";
        _directory.FailResponseReads = true;

        var beforeCode = await QuestionsAsync("jordan.langley");
        var afterCode = await VerifyAsync("jordan.langley");

        Assert.All(beforeCode, question => Assert.DoesNotContain(question, OwnAnswers.Keys));
        Assert.Equal(RecoveryErrorCodes.MethodUnavailable, afterCode.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6116);
    }

    [Theory]
    [InlineData(new[] { " " }, new string[0], false)]
    [InlineData(new string[0], new[] { "" }, false)]
    [InlineData(new[] { " ", "Domain Users" }, new string[0], true)]
    [InlineData(new string[0], new string[0], true)]
    public void Blank_profile_entries_match_nothing(string[] groups, string[] ous, bool matches)
    {
        var profile = new RecoveryProfile { Groups = groups, Ous = ous };
        var jordan = new RecoveryAccount(FakeDirectory.Jordan, FakeDirectory.JordanRecoveryEmail, 0, [FakeDirectory.DomainUsers]);

        Assert.Equal(matches, RecoveryEligibility.Matches(profile, jordan, new Dictionary<string, string?> { ["Domain Users"] = FakeDirectory.DomainUsers }));
        Assert.Equal(groups.Concat(ous).Any(entry => !string.IsNullOrWhiteSpace(entry)), profile.IsExplicit);
    }

    [Theory]
    [InlineData("jordan.langley", false)]
    [InlineData("nobody.here", false)]
    [InlineData("jordan.langley", true)]
    public async Task Questions_and_refused_answers_take_the_same_minimum_time(string username, bool failLookups)
    {
        QuestionsOnly();
        _floor = TimeSpan.FromSeconds(3.5);
        _directory.FailRecoveryLookups = failLookups;

        var questions = SendAsync(RecoveryOperations.Questions, new RecoveryQuestionsRequest(username, PortalSession));
        var answers = AnswerAsync(username, ["What was the make of your first car?"], _ => "wrong");

        Assert.All(await TestBroker.AdvanceUntilDoneAsync(_time, _floor * 2, questions, answers), took => Assert.True(took >= _floor, $"{took}"));
        Assert.True((await questions).Success);
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, (await answers).ErrorCode);
    }

    [Fact]
    public async Task When_the_code_is_required_the_real_questions_only_come_after_it()
    {
        _policy["Recovery:SecurityQuestions"] = "Required";

        var beforeCode = await QuestionsAsync("jordan.langley");
        var answeredEarly = await AnswerAsync("jordan.langley", OwnAnswers.Keys);
        var afterCode = Step(await VerifyAsync("jordan.langley"));
        var done = Step(await AnswerAsync("jordan.langley", afterCode.Questions!.Select(question => question.Text)));

        Assert.All(beforeCode, question => Assert.DoesNotContain(question, OwnAnswers.Keys));
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, answeredEarly.ErrorCode);
        Assert.Null(afterCode.ResetToken);
        Assert.Equal(2, afterCode.Questions!.Count);
        Assert.All(afterCode.Questions, question => Assert.Contains(question.Text, OwnAnswers.Keys));
        Assert.True((await ResetAsync(done.ResetToken!)).Success);
        Assert.Contains("a code sent to this address and the account's security questions", (await _mailer.NextAsync()).TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_both_methods_optional_either_one_is_enough()
    {
        _policy["Recovery:EmailCode"] = "Optional";
        _policy["Recovery:SecurityQuestions"] = "Optional";

        var byCode = Step(await VerifyAsync("jordan.langley"));
        var byQuestions = Step(await AnswerAsync("jordan.langley", await QuestionsAsync("jordan.langley", OtherSession), session: OtherSession));

        Assert.NotNull(byCode.ResetToken);
        Assert.NotNull(byQuestions.ResetToken);
        Assert.True((await StartAsync("nobody")).PayloadAs<RecoveryStartResult>() is { CodeOffered: true, QuestionsOffered: true });
    }

    [Fact]
    public async Task Two_optional_methods_can_both_be_needed_in_either_order()
    {
        _policy["Recovery:EmailCode"] = "Optional";
        _policy["Recovery:SecurityQuestions"] = "Optional";
        _policy["Recovery:MinimumOptionalMethods"] = "2";

        Assert.True((await StartAsync("jordan.langley")).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        var afterQuestions = Step(await AnswerAsync("jordan.langley", await QuestionsAsync("jordan.langley")));
        var afterCode = Step(await SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest("jordan.langley", code, PortalSession)));

        Assert.True(afterQuestions is { ResetToken: null, CodeNeeded: true });
        Assert.NotNull(afterCode.ResetToken);
    }

    [Fact]
    public async Task A_reset_token_isnt_enough_once_the_account_needs_more_than_it_proved()
    {
        _policy["Recovery:Profiles:0:Name"] = "Kids";
        _policy["Recovery:Profiles:0:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
        var token = Step(await VerifyAsync("jordan.langley")).ResetToken!;

        // The account moves to an OU whose profile also asks for security answers before the token is used.
        _directory.Replace(FakeDirectory.Jordan with { DistinguishedName = "CN=Jordan Langley,OU=Kids,DC=example,DC=test" });
        var reset = await ResetAsync(token);
        var again = await ResetAsync(token);

        Assert.Equal(RecoveryErrorCodes.InvalidToken, reset.ErrorCode);
        Assert.Equal(RecoveryResetOperation.InvalidTokenMessage, reset.ErrorMessage);
        Assert.Equal(RecoveryErrorCodes.InvalidToken, again.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6007 && record.Message.Contains("'Kids' now asks for more", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_reset_token_earned_with_fewer_right_answers_than_the_profile_now_needs_is_refused()
    {
        QuestionsOnly();
        _policy["SecurityQuestions:QuestionsToAsk"] = "3";
        _policy["Recovery:CorrectAnswersRequired"] = "1";
        _policy["Recovery:Profiles:0:Name"] = "Kids";
        _policy["Recovery:Profiles:0:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Off";
        _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
        _policy["Recovery:Profiles:0:CorrectAnswersRequired"] = "3";
        var asked = await QuestionsAsync("jordan.langley");
        var first = asked[0];
        var token = Step(await AnswerAsync("jordan.langley", asked, question => question == first ? OwnAnswers[question] : "no idea")).ResetToken!;

        // One right answer was enough where Jordan was; the profile he's under now needs all three.
        _directory.Replace(FakeDirectory.Jordan with { DistinguishedName = "CN=Jordan Langley,OU=Kids,DC=example,DC=test" });
        var reset = await ResetAsync(token);

        Assert.Equal(RecoveryErrorCodes.InvalidToken, reset.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid));
    }

    [Fact]
    public async Task A_reset_token_counts_the_authenticator_only_when_it_was_used_to_get_it()
    {
        _policy["Authenticator:Enabled"] = "true";
        _policy["Recovery:Profiles:0:Name"] = "Kids";
        _policy["Recovery:Profiles:0:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:0:Authenticator"] = "Required";
        Enroll("jordan.langley");
        var token = Step(await VerifyAsync("jordan.langley")).ResetToken!;

        // The account moves to an OU whose profile also asks for the authenticator app before the token is used.
        _directory.Replace(FakeDirectory.Jordan with { DistinguishedName = "CN=Jordan Langley,OU=Kids,DC=example,DC=test" });
        var reset = await ResetAsync(token);

        Assert.Equal(RecoveryErrorCodes.InvalidToken, reset.ErrorCode);
        Assert.False(_directory.ChangedPasswords.ContainsKey(FakeDirectory.Jordan.Sid));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6007 && record.Message.Contains("'Kids' now asks for more", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("jordan.langley")]
    [InlineData("nobody.here")]
    public async Task An_authenticator_section_that_cant_be_used_fails_every_recovery_request_alike_while_a_profile_takes_codes(string username)
    {
        // The name shown in the app can't contain a colon, which breaks the section's rules.
        _policy["Authenticator:Issuer"] = "SHIP: Example";
        _policy["Recovery:Authenticator"] = "Optional";

        await TestBroker.RefusedForBrokenRulesAsync(() => StartAsync(username));
        await TestBroker.RefusedForBrokenRulesAsync(() => AuthenticatorAsync(username, "123456"));

        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }

    [Fact]
    public async Task An_authenticator_section_that_cant_be_used_doesnt_matter_to_recovery_without_authenticator_codes()
    {
        _policy["Authenticator:Issuer"] = "SHIP: Example";

        var verified = Step(await VerifyAsync("jordan.langley"));

        Assert.NotNull(verified.ResetToken);
    }

    [Fact]
    public async Task An_admin_profile_lets_protected_accounts_recover_with_a_code_and_their_answers()
    {
        AdminProfile(allowProtected: true);

        var afterCode = Step(await VerifyAsync("nested.admin"));
        var done = Step(await AnswerAsync("nested.admin", afterCode.Questions!.Select(question => question.Text)));
        var reset = await ResetAsync(done.ResetToken!);

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[_directory.Named("nested.admin").Sid]);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6006 && record.Message.Contains("'Administrators'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("nested.admin", false, "Domain Admins")]
    [InlineData("domain.admin", true, "Domain Admins")]
    [InlineData("Administrator", true, "Domain Admins")]
    public async Task Protected_accounts_need_a_profile_that_names_them_and_allows_it(string username, bool allowProtected, string? group)
    {
        AdminProfile(allowProtected, group);

        Assert.True((await StartAsync(username)).Success);

        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6002 && record.Message.Contains(username, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("jordan.langley")]
    [InlineData("nobody.here")]
    public async Task A_security_questions_section_that_cant_be_used_fails_every_recovery_request_alike(string username)
    {
        // More questions asked than set up breaks the section's rules; recovery depends on it, so it refuses for anyone.
        _policy["SecurityQuestions:QuestionsToAsk"] = "5";

        await TestBroker.RefusedForBrokenRulesAsync(() => StartAsync(username));
        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(RecoveryOperations.Questions, new RecoveryQuestionsRequest(username, PortalSession)));

        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }

    [Fact]
    public async Task A_profile_allowing_protected_accounts_without_naming_them_is_not_used_at_all()
    {
        AdminProfile(allowProtected: true, group: null);

        await TestBroker.RefusedForBrokenRulesAsync(() => StartAsync("nested.admin"));

        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
    }

    [Fact]
    public async Task The_first_matching_profile_wins_and_the_start_answer_never_shows_which()
    {
        _policy["Recovery:Profiles:0:Name"] = "Kids";
        _policy["Recovery:Profiles:0:Ous:0"] = "OU=Kids,DC=example,DC=test";
        _policy["Recovery:Profiles:0:EmailCode"] = "Off";
        _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
        _policy["Recovery:Profiles:1:Name"] = "Everyone in Domain Users";
        _policy["Recovery:Profiles:1:Groups:0"] = "Domain Users";

        var kid = await StartAsync("kid");
        var jordan = await StartAsync("jordan.langley");
        var nobody = await StartAsync("nobody.here");

        Assert.Equal(kid.Payload!.Value.GetRawText(), jordan.Payload!.Value.GetRawText());
        Assert.Equal(kid.Payload!.Value.GetRawText(), nobody.Payload!.Value.GetRawText());
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6002 && record.Message.Contains("'Kids' doesn't use email codes", StringComparison.Ordinal));
        Assert.All(await QuestionsAsync("kid"), question => Assert.Contains(question, OwnAnswers.Keys));
        Assert.All(await QuestionsAsync("jordan.langley"), question => Assert.DoesNotContain(question, OwnAnswers.Keys));
    }

    [Fact]
    public async Task Wrong_answers_pause_the_account_and_tell_its_owner_once()
    {
        QuestionsOnly();
        _policy["SecurityQuestions:MaxWrongAnswers"] = "3";
        var asked = await QuestionsAsync("jordan.langley");

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(RecoveryErrorCodes.InvalidAnswers, (await AnswerAsync("jordan.langley", asked, _ => "wrong")).ErrorCode);
        }

        var whilePaused = await AnswerAsync("jordan.langley", asked);
        var notice = await _mailer.NextAsync();
        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, whilePaused.ErrorCode);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, notice.To);
        Assert.Contains("wrong 3 times", notice.TextBody, StringComparison.Ordinal);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6103);

        _time.Advance(TimeSpan.FromMinutes(30));
        Assert.NotNull(Step(await AnswerAsync("jordan.langley", asked)).ResetToken);
    }

    [Fact]
    public async Task Profiles_decide_how_many_answers_must_be_right_and_only_the_asked_questions_count()
    {
        QuestionsOnly();
        _policy["Recovery:CorrectAnswersRequired"] = "1";
        var asked = await QuestionsAsync("jordan.langley");
        var notAsked = OwnAnswers.Keys.Except(asked).Single();

        var swapped = await AnswerAsync("jordan.langley", [asked[0], notAsked]);
        var oneRight = await AnswerAsync("jordan.langley", asked, question => question == asked[0] ? OwnAnswers[question] : "wrong");

        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, swapped.ErrorCode);
        Assert.NotNull(Step(oneRight).ResetToken);
    }

    [Fact]
    public async Task After_the_code_an_account_without_answers_hears_that_another_method_is_missing()
    {
        _policy["Recovery:SecurityQuestions"] = "Required";

        var verify = await VerifyAsync("no.answers");

        Assert.Equal(RecoveryErrorCodes.MethodUnavailable, verify.ErrorCode);
    }

    [Theory]
    [InlineData("nobody.here", 0)]
    [InlineData("no.answers", 0)]
    [InlineData("switched.off", 0)]
    [InlineData("expensive", 0)]
    [InlineData("paused", 0)]
    [InlineData("jordan.langley", 2 * TestBroker.AnswerHashIterations)]
    public async Task Every_failed_answer_check_waits_as_long_as_the_costliest_check_and_only_real_answers_are_hashed(string username, long hashed)
    {
        QuestionsOnly();
        // Checking 2 answers of the most allowed cost (2 x 5000 iterations) takes 1 s at this speed.
        _options = options => options.AnswerCheckTimePerMillionIterations = TimeSpan.FromSeconds(100);
        // Answers costing more to check than allowed (3 x 2000 > 5000) aren't used, so this account has none usable.
        var expensive = _directory.Add("1220", "expensive", "expensive@personal.example");
        _directory.Responses[expensive.Sid] =
            "0002#.#.#<ResponseSet caseInsensitive=\"true\" minRandomRequired=\"2\">" +
            "<response adminDefined=\"false\"><challenge>One?</challenge><answer format=\"PBKDF2_SHA512\" hashcount=\"2000\" salt=\"abc\">AAAA</answer></response>" +
            "<response adminDefined=\"false\"><challenge>Two?</challenge><answer format=\"PBKDF2_SHA512\" hashcount=\"2000\" salt=\"abc\">AAAA</answer></response>" +
            "</ResponseSet>";
        if (username == "paused")
        {
            _policy["SecurityQuestions:MaxWrongAnswers"] = "1";
            username = "jordan.langley";
            var first = AnswerAsync(username, await QuestionsAsync(username), _ => "certainly wrong");
            _time.Advance(TimeSpan.FromSeconds(1));
            await first.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        }

        var asked = await QuestionsAsync(username);
        var before = _questions!.WorkSpent;

        var answered = AnswerAsync(username, asked, _ => "certainly wrong");
        Assert.False(answered.IsCompleted);
        _time.Advance(TimeSpan.FromSeconds(1) - TimeSpan.FromMilliseconds(1));
        Assert.False(answered.IsCompleted);
        _time.Advance(TimeSpan.FromMilliseconds(1));

        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, (await answered.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken)).ErrorCode);
        Assert.Equal(hashed, _questions.WorkSpent - before);
    }

    [Fact]
    public async Task Answers_the_broker_has_no_slot_to_check_are_refused_without_counting_as_wrong()
    {
        QuestionsOnly();
        _policy["SecurityQuestions:MaxWrongAnswers"] = "1";
        _options = options => options.MaxConcurrentAnswerChecks = 1;
        var asked = await QuestionsAsync("jordan.langley");
        var before = _questions!.WorkSpent;

        _questions.CheckSlots.Wait(TestContext.Current.CancellationToken);
        BrokerResponse busy;
        try
        {
            busy = await AnswerAsync("jordan.langley", asked);
        }
        finally
        {
            _questions.CheckSlots.Release();
        }

        Assert.Equal(RecoveryErrorCodes.InvalidAnswers, busy.ErrorCode);
        Assert.Equal(0, _questions.WorkSpent - before);
        // Not a wrong try: with one allowed, the right answers still work.
        Assert.NotNull(Step(await AnswerAsync("jordan.langley", asked)).ResetToken);
    }

    [Fact]
    public async Task Answers_saved_by_PWM_work_and_the_user_is_told_to_save_them_again()
    {
        QuestionsOnly();
        _directory.Responses[FakeDirectory.Jordan.Sid] =
            "0002#.#.#<ResponseSet caseInsensitive=\"true\" minRandomRequired=\"2\">" +
            "<response adminDefined=\"true\"><challenge>Favourite colour?</challenge><answer format=\"SHA1_SALT\" hashcount=\"3\" salt=\"Qx7GmT2pVbN9cLs4WkZ1hY8rJd3FeA6u\">B:4lqO9rymTx70qx2WtvC3bGEOrQM=</answer></response>" +
            "<response adminDefined=\"true\"><challenge>First pet?</challenge><answer format=\"PBKDF2_SHA256\" hashcount=\"1000\" salt=\"Qx7GmT2pVbN9cLs4WkZ1hY8rJd3FeA6u\">" +
            "afUEnBTlYhsgZRG68rq+WrAwuELxG0wCsK5W/bTXTfrrKm31oJ/Zw1xdmJNQ8vTTrV0byGrGMQEjQ14anQThZ2gZosmAl4jeUITCE/xOd/ATDxs6KYHsXp2zZT8LXH2E/jW9H8guzcYSuKqy8MhZASy6sHhF5ofLQzp3jYLoH7g=</answer></response>" +
            "</ResponseSet>";
        var pwm = new Dictionary<string, string> { ["Favourite colour?"] = "blue", ["First pet?"] = "Rex" };

        var done = Step(await AnswerAsync("jordan.langley", await QuestionsAsync("jordan.langley"), question => pwm[question]));
        var reset = await ResetAsync(done.ResetToken!);

        Assert.True(reset.PayloadAs<RecoveryResetResult>()!.UpdateQuestions);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6101 && record.Message.Contains("PWM", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_mail_recovery_still_works_for_profiles_that_only_need_questions()
    {
        QuestionsOnly();
        _mailer.IsConfigured = false;

        var start = await StartAsync("jordan.langley");

        Assert.True(start.PayloadAs<RecoveryStartResult>() is { CodeOffered: false, QuestionsOffered: true });
        Assert.NotNull(Step(await AnswerAsync("jordan.langley", await QuestionsAsync("jordan.langley"))).ResetToken);
    }

    [Fact]
    public async Task A_group_a_profile_names_that_doesnt_exist_is_logged_and_lookups_are_cached()
    {
        _policy["Recovery:Profiles:0:Name"] = "Typo";
        _policy["Recovery:Profiles:0:Groups:0"] = "Domain Admns";

        await StartAsync("jordan.langley");
        await StartAsync("no.answers");

        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6107 && record.Message.Contains("Domain Admns", StringComparison.Ordinal));
        Assert.Equal(1, _directory.GroupLookups);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_profile_group_that_isnt_found_refuses_recovery_rather_than_falling_through_to_a_weaker_profile(bool typoFirst)
    {
        // A stricter profile for staff, with the group misspelled; everyone else gets the default (a code by email).
        var (typo, good) = typoFirst ? (0, 1) : (1, 0);
        _policy[$"Recovery:Profiles:{typo}:Name"] = "Staff";
        _policy[$"Recovery:Profiles:{typo}:Groups:0"] = "Domain Userz";
        _policy[$"Recovery:Profiles:{typo}:SecurityQuestions"] = "Required";
        _policy[$"Recovery:Profiles:{good}:Name"] = "Users";
        _policy[$"Recovery:Profiles:{good}:Groups:0"] = "Domain Users";

        var start = await StartAsync("jordan.langley");

        Assert.True(start.Success, start.ErrorMessage);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6107 && record.Message.Contains("Domain Userz", StringComparison.Ordinal));
        if (typoFirst)
        {
            Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
            Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6002 && record.Message.Contains("'Domain Userz'", StringComparison.Ordinal));
        }
        else
        {
            // A profile after the one that matched can't change the outcome.
            Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await _mailer.NextAsync()).To);
        }
    }

    [Fact]
    public async Task Answers_never_reach_the_log_or_ToString()
    {
        QuestionsOnly();
        var asked = await QuestionsAsync("jordan.langley");
        await AnswerAsync("jordan.langley", asked, _ => "wrong guess");
        var done = Step(await AnswerAsync("jordan.langley", asked));

        var printed = string.Join('\n', _logs.GetSnapshot().Select(record => $"{record.Message} {string.Join(' ', record.StructuredState?.Select(pair => pair.Value) ?? [])}"));
        printed += new RecoveryAnswer(asked[0], OwnAnswers[asked[0]]).ToString() +
                   new RecoveryAnswerRequest("jordan.langley", PortalSession, [.. asked.Select(question => new RecoveryAnswer(question, OwnAnswers[question]))]).ToString() +
                   done.ToString();
        Assert.Contains("Security answers accepted", printed, StringComparison.Ordinal);
        Assert.DoesNotContain("wrong guess", printed, StringComparison.Ordinal);
        Assert.DoesNotContain(done.ResetToken!, printed, StringComparison.Ordinal);
        foreach (var answer in OwnAnswers.Values)
        {
            Assert.DoesNotContain(answer, printed, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static TheoryData<RecoveryMethodUse, RecoveryMethodUse, int, bool, bool, bool, bool, RecoveryStep> Steps => new()
    {
        { RecoveryMethodUse.Required, RecoveryMethodUse.Off, 0, false, false, true, true, RecoveryStep.Code },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Off, 0, true, false, true, true, RecoveryStep.Done },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Off, 0, false, false, false, true, RecoveryStep.Impossible },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Required, 0, true, false, true, true, RecoveryStep.Questions },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Required, 0, true, false, true, false, RecoveryStep.Impossible },
        { RecoveryMethodUse.Off, RecoveryMethodUse.Required, 0, false, false, false, true, RecoveryStep.Questions },
        { RecoveryMethodUse.Optional, RecoveryMethodUse.Optional, 0, false, false, true, true, RecoveryStep.Code },
        { RecoveryMethodUse.Optional, RecoveryMethodUse.Optional, 0, false, false, false, true, RecoveryStep.Questions },
        { RecoveryMethodUse.Optional, RecoveryMethodUse.Optional, 0, false, true, true, true, RecoveryStep.Done },
        { RecoveryMethodUse.Optional, RecoveryMethodUse.Optional, 2, false, true, true, true, RecoveryStep.Code },
        { RecoveryMethodUse.Optional, RecoveryMethodUse.Optional, 2, false, true, false, true, RecoveryStep.Impossible },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Optional, 1, true, false, true, true, RecoveryStep.Questions },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Optional, 0, true, false, true, true, RecoveryStep.Done },
        { RecoveryMethodUse.Off, RecoveryMethodUse.Off, 0, false, false, true, true, RecoveryStep.Impossible },
        // Asking for more optional methods than are turned on is never lowered to what's there.
        { RecoveryMethodUse.Required, RecoveryMethodUse.Off, 1, true, false, true, true, RecoveryStep.Impossible },
        { RecoveryMethodUse.Required, RecoveryMethodUse.Optional, 2, true, true, true, true, RecoveryStep.Impossible },
    };

    [Theory]
    [MemberData(nameof(Steps))]
    public void Profiles_combine_required_and_optional_methods(
        RecoveryMethodUse email, RecoveryMethodUse questions, int minimumOptional, bool emailProven, bool questionsProven, bool emailPossible, bool questionsPossible, RecoveryStep expected)
    {
        var profile = new RecoveryProfile { EmailCode = email, SecurityQuestions = questions, MinimumOptionalMethods = minimumOptional };

        Assert.Equal(expected, profile.Next(emailProven, questionsProven, emailPossible, questionsPossible));
    }

    [Fact]
    public void Asking_for_more_optional_methods_than_are_turned_on_is_refused_by_the_policy()
    {
        var profile = new RecoveryProfile { EmailCode = RecoveryMethodUse.Required, SecurityQuestions = RecoveryMethodUse.Off, MinimumOptionalMethods = 1 };
        var policy = new RecoveryPolicy { EmailCode = RecoveryMethodUse.Required, SecurityQuestions = RecoveryMethodUse.Optional, MinimumOptionalMethods = 2 };
        var fine = new RecoveryProfile { EmailCode = RecoveryMethodUse.Required, SecurityQuestions = RecoveryMethodUse.Optional, MinimumOptionalMethods = 1 };

        var profileErrors = profile.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(profile)).ToList();
        var policyErrors = policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)).ToList();

        Assert.Equal([nameof(RecoveryProfile.MinimumOptionalMethods)], Assert.Single(profileErrors).MemberNames);
        Assert.Equal([nameof(RecoveryPolicy.MinimumOptionalMethods)], Assert.Single(policyErrors).MemberNames);
        Assert.Empty(fine.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(fine)));
    }

    [Fact]
    public void Profiles_and_their_lists_are_read_from_policy_json_and_a_plain_string_for_a_list_is_refused()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Recovery:Profiles:0:Name"] = "Admins",
            ["Recovery:Profiles:0:Groups:0"] = "Domain Admins",
            ["Recovery:Profiles:0:Groups:1"] = "Enterprise Admins",
            ["Recovery:Profiles:0:SecurityQuestions"] = "Required",
            ["Recovery:Profiles:1:Name"] = "Everyone",
        }).Build();

        var policy = BrokerPolicy.Read<RecoveryPolicy>(config, RecoveryPolicy.SectionName);

        Assert.Equal(["Admins", "Everyone"], policy.Profiles.Select(profile => profile.Name));
        Assert.Equal(["Domain Admins", "Enterprise Admins"], policy.Profiles[0].Groups);
        Assert.Equal(RecoveryMethodUse.Required, policy.Profiles[0].SecurityQuestions);
        Assert.Equal(RecoveryMethodUse.Required, policy.Profiles[1].EmailCode);
        Assert.Equal(RecoveryPolicy.DefaultProfileName, policy.AllProfiles.Last().Name);

        var plain = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Recovery:Profiles:0:Groups"] = "Domain Admins" }).Build();
        Assert.Throws<InvalidOperationException>(() => BrokerPolicy.Read<RecoveryPolicy>(plain, RecoveryPolicy.SectionName));

        // A profile that is null or plain text is refused rather than dropped, like any list item of the wrong shape.
        foreach (var item in new string?[] { null, "Administrators" })
        {
            var malformed = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Recovery:Profiles:0"] = item }).Build();
            Assert.Throws<InvalidOperationException>(() => BrokerPolicy.Read<RecoveryPolicy>(malformed, RecoveryPolicy.SectionName));
        }
    }

    private void AdminProfile(bool allowProtected, string? group = "Domain Admins")
    {
        _policy["Recovery:Profiles:0:Name"] = "Administrators";
        if (group is not null)
        {
            _policy["Recovery:Profiles:0:Groups:0"] = group;
        }

        _policy["Recovery:Profiles:0:AllowProtectedAccounts"] = allowProtected ? "true" : "false";
        _policy["Recovery:Profiles:0:EmailCode"] = "Required";
        _policy["Recovery:Profiles:0:SecurityQuestions"] = "Required";
    }

    [Fact]
    public async Task An_authenticator_only_profile_resets_with_a_code_from_the_app_and_sends_no_email_code()
    {
        AuthenticatorOnly();
        var secret = Enroll("jordan.langley");

        var start = (await StartAsync("jordan.langley")).PayloadAs<RecoveryStartResult>()!;
        var verified = Step(await AuthenticatorAsync("jordan.langley", CodeFor(secret)));
        var reset = await ResetAsync(verified.ResetToken!);

        Assert.True(start is { CodeOffered: false, QuestionsOffered: false, AuthenticatorOffered: true });
        Assert.Equal(RecoveryStartOperation.AuthenticatorOnlyMessage, start.Message);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
        var notice = await _mailer.NextAsync();
        Assert.Contains("a code from the account's authenticator app", notice.TextBody, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1214);
    }

    [Fact]
    public async Task A_ticket_key_that_cant_be_read_refuses_before_an_emailed_or_authenticator_code_is_used_up()
    {
        Assert.True((await StartAsync("jordan.langley")).Success);
        var emailed = FakeMailer.CodeIn(await _mailer.NextAsync());
        _ticketKey.Unavailable = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest("jordan.langley", emailed, PortalSession)));
        _ticketKey.Unavailable = false;
        Step(await SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest("jordan.langley", emailed, PortalSession)));
    }

    [Fact]
    public async Task A_ticket_key_that_cant_be_read_refuses_before_a_recovery_code_is_used_up()
    {
        AuthenticatorOnly();
        Enroll("jordan.langley");
        Assert.True((await StartAsync("jordan.langley")).Success);

        _ticketKey.Unavailable = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => AuthenticatorAsync("jordan.langley", "abcdefghjk"));
        _ticketKey.Unavailable = false;

        Assert.NotNull(Step(await AuthenticatorAsync("jordan.langley", "abcdefghjk")).ResetToken);
    }

    [Fact]
    public async Task A_recovery_code_works_once_for_recovery()
    {
        AuthenticatorOnly();
        Enroll("jordan.langley");

        var first = await AuthenticatorAsync("jordan.langley", "abcde-fghjk");
        var again = await AuthenticatorAsync("jordan.langley", "abcde-fghjk", OtherSession);

        Assert.NotNull(Step(first).ResetToken);
        Assert.Equal(RecoveryErrorCodes.InvalidAuthenticatorCode, again.ErrorCode);
    }

    [Theory]
    [InlineData("jordan.langley", "wrong code")]
    [InlineData("nobody.here", "no such user")]
    [InlineData("no.answers", "no authenticator set up")]
    [InlineData("domain.admin", "protected account")]
    [InlineData("jordan.langley", "lookup fails")]
    public async Task Every_refused_authenticator_code_gets_the_same_answer_after_the_same_time(string username, string why)
    {
        AuthenticatorOnly();
        _floor = TimeSpan.FromSeconds(3.5);
        var secret = Enroll("jordan.langley");
        Enroll("domain.admin");
        _directory.FailRecoveryLookups = why == "lookup fails";
        var code = why == "wrong code" ? "000000" : CodeFor(secret);

        var answer = AuthenticatorAsync(username, code);

        Assert.True((await TestBroker.AdvanceUntilDoneAsync(_time, _floor * 2, answer))[0] >= _floor);
        var refused = await answer;
        Assert.Equal(RecoveryErrorCodes.InvalidAuthenticatorCode, refused.ErrorCode);
        Assert.Equal(RecoveryAuthenticatorOperation.InvalidCodeMessage, refused.ErrorMessage);
    }

    [Fact]
    public async Task A_profile_can_ask_for_the_emailed_code_and_the_authenticator_in_either_order()
    {
        _policy["Authenticator:Enabled"] = "true";
        _policy["Recovery:Authenticator"] = "Required";
        var secret = Enroll("jordan.langley");

        var codeFirst = Step(await VerifyAsync("jordan.langley"));
        var thenApp = Step(await AuthenticatorAsync("jordan.langley", CodeFor(secret)));
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        var appFirst = Step(await AuthenticatorAsync("jordan.langley", CodeFor(secret), OtherSession));

        Assert.True(codeFirst is { ResetToken: null, AuthenticatorNeeded: true, CodeNeeded: false });
        Assert.NotNull(thenApp.ResetToken);
        Assert.True(appFirst is { ResetToken: null, CodeNeeded: true });
    }

    [Fact]
    public async Task Wrong_codes_during_recovery_pause_recovery_but_not_signing_in()
    {
        AuthenticatorOnly();
        var secret = Enroll("jordan.langley");
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(RecoveryErrorCodes.InvalidAuthenticatorCode, (await AuthenticatorAsync("jordan.langley", "000000")).ErrorCode);
        }

        var paused = await AuthenticatorAsync("jordan.langley", CodeFor(secret));
        var challenge = (await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession)))
            .PayloadAs<SignInResult>()!.SecondFactor!.Token;
        var signIn = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, CodeFor(secret)));

        Assert.Equal(RecoveryErrorCodes.InvalidAuthenticatorCode, paused.ErrorCode);
        Assert.True(signIn.Success, signIn.ErrorMessage);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1207);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task An_authenticator_the_user_could_have_written_themselves_is_never_used_for_recovery_in_either_format(bool userCanWrite, bool shipFormat)
    {
        AuthenticatorOnly();
        _policy["Authenticator:Storage"] = "DirectoryAttribute";
        var secret = Base32.Decode("JBSWY3DPEHPK3PXP")!;
        // A bare PWM secret is what someone with the password could put there over LDAP if AD let the account write it; SHIP's
        // own format can't be made without the broker's key, but an older value of it (recovery codes not yet used, a replaced
        // secret) could be written back just the same.
        _directory.AuthenticatorValues[FakeDirectory.Jordan.Sid] = shipFormat
            ? ShipOtpFormat.Write(new AuthenticatorRecord(secret, _time.GetUtcNow(), [], OtpFormat.Ship), FakeDirectory.Jordan.Sid, _authenticatorKey.Value.Span)
            : "JBSWY3DPEHPK3PXP";
        if (userCanWrite)
        {
            _directory.MayWriteOwnAuthenticator.Add(FakeDirectory.Jordan.Sid);
        }

        var answer = await AuthenticatorAsync("jordan.langley", CodeFor(Base32.Decode("JBSWY3DPEHPK3PXP")!));

        var trusted = !userCanWrite;
        Assert.Equal(trusted ? null : RecoveryErrorCodes.InvalidAuthenticatorCode, answer.ErrorCode);
        Assert.Equal(!trusted, _logs.GetSnapshot().Any(record => record.Id.Id == 1212));
    }

    [Fact]
    public async Task Without_authenticator_apps_turned_on_the_method_is_never_offered_or_accepted()
    {
        _policy["Recovery:Authenticator"] = "Optional";
        var secret = Enroll("jordan.langley");

        var start = (await StartAsync("jordan.langley")).PayloadAs<RecoveryStartResult>()!;
        var refused = await AuthenticatorAsync("jordan.langley", CodeFor(secret));

        Assert.False(start.AuthenticatorOffered);
        Assert.Equal(RecoveryErrorCodes.InvalidAuthenticatorCode, refused.ErrorCode);
    }
}