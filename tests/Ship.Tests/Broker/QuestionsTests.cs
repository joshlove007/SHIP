using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class QuestionsTests
{
    private static readonly string[] Pool = ["What street did you grow up on?", "What was the name of your first pet?", "In what city were you born?", "What was your first car?"];

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FixedPepper _pepper = new(7);
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["SecurityQuestions:Enabled"] = "true",
        ["SecurityQuestions:QuestionsToSet"] = "3",
        ["SecurityQuestions:Questions:0"] = Pool[0],
        ["SecurityQuestions:Questions:1"] = Pool[1],
        ["SecurityQuestions:Questions:2"] = Pool[2],
        ["SecurityQuestions:Questions:3"] = Pool[3],
    };

    private FakeResponseFiles? _files;
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IAnswerPepper>(_pepper);
        if (_files is not null)
        {
            services.AddSingleton<IResponseStore>(_files);
        }
    });

    private static SecurityAnswer[] Good =>
    [
        new(Pool[0], "Elm Street"),
        new(Pool[1], "Rex the dog"),
        new(Pool[2], "Springfield"),
    ];

    private async Task<BrokerResponse> SaveAsync(SessionRequest session, params SecurityAnswer[] answers) =>
        await Broker.SendAsync(_time, QuestionsOperations.Save, new SecurityQuestionsSaveRequest(session, answers));

    private async Task<SecurityQuestionsStatus> MineAsync(SessionRequest session)
    {
        var response = await Broker.SendAsync(_time, QuestionsOperations.Mine, session);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SecurityQuestionsStatus>()!;
    }

    [Fact]
    public async Task Users_see_the_rules_and_whether_they_have_answers_but_never_the_answers()
    {
        _policy["SecurityQuestions:PromptAfterSignIn"] = "true";
        var session = await Broker.SignInAsync(_time);

        var before = await MineAsync(session);
        Assert.True(before is { Enabled: true, IsSet: false, PromptToSetUp: true });
        Assert.Equal(Pool, before.Rules!.Pool);
        Assert.Equal(3, before.Rules.QuestionsToSet);
        Assert.Equal(_time.GetUtcNow() + TimeSpan.FromMinutes(15), before.RecentSignInUntil);

        var saved = await SaveAsync(session, Good);
        Assert.True(saved.Success, saved.ErrorMessage);
        var after = saved.PayloadAs<SecurityQuestionsStatus>()!;
        Assert.True(after is { IsSet: true, PromptToSetUp: false, NeedsUpgrade: false });
        Assert.Equal(Good.Select(answer => answer.Question), after.Questions);
        Assert.DoesNotContain("Elm", saved.Payload!.Value.GetRawText(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Answers_are_stored_in_SHIPs_format_by_the_user_or_else_by_the_broker_on_their_own_entry()
    {
        var session = await Broker.SignInAsync(_time);

        Assert.True((await SaveAsync(session, Good)).Success);

        var stored = _directory.Responses[FakeDirectory.Jordan.Sid];
        Assert.StartsWith(ShipResponseSet.Prefix, stored, StringComparison.Ordinal);
        Assert.DoesNotContain("Springfield", stored, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(
            ["jordan.langley pwmResponseSet by jordan.langley as User", "jordan.langley pwmResponseSet by jordan.langley as Broker"],
            _directory.ResponseWrites);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6106);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6104 && record.Message.Contains("jordan.langley", StringComparison.Ordinal));
        Assert.True(StoredResponseSet.Parse(stored)!.Usable[0].Answer.Matches("ELM street", _pepper));
    }

    [Fact]
    public async Task Users_who_may_write_the_attribute_themselves_never_use_the_broker_and_the_attribute_is_configurable()
    {
        _policy["SecurityQuestions:Attribute"] = "shipAnswers";
        _directory.MayWriteOwnResponses.Add(FakeDirectory.Jordan.Sid);
        var session = await Broker.SignInAsync(_time);

        Assert.True((await SaveAsync(session, Good)).Success);

        Assert.Equal(["jordan.langley shipAnswers by jordan.langley as User"], _directory.ResponseWrites);
        Assert.Equal("shipAnswers", _directory.LastResponsesAttribute);
    }

    [Fact]
    public async Task Answers_can_live_in_the_brokers_encrypted_files_instead()
    {
        _policy["SecurityQuestions:Storage"] = "BrokerFiles";
        _files = new FakeResponseFiles();
        var session = await Broker.SignInAsync(_time);

        Assert.True((await SaveAsync(session, Good)).Success);

        Assert.StartsWith(ShipResponseSet.Prefix, _files.Files[FakeDirectory.Jordan.Sid], StringComparison.Ordinal);
        Assert.Empty(_directory.ResponseWrites);
        Assert.True((await MineAsync(session)).IsSet);
    }

    [Fact]
    public async Task Answers_kept_in_files_can_be_cleared_before_anyone_saved_any()
    {
        // Clearing someone's answers (the admin console) must work when the responses folder doesn't exist yet.
        using var folder = new TempDirectory();
        var store = new ResponseFileStore(Path.Combine(folder.Path, "responses"), path => File.Exists(path) ? File.ReadAllBytes(path) : null, File.WriteAllBytes);
        var jordan = FakeDirectory.Jordan;
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(ResponseWriteOutcome.Written, await store.WriteAsync(jordan, null, jordan, ct));
        Assert.Equal(ResponseWriteOutcome.Written, await store.WriteAsync(jordan, "stored", jordan, ct));
        Assert.Equal("stored", await store.ReadAsync(jordan, ct));
        Assert.Equal(ResponseWriteOutcome.Written, await store.WriteAsync(jordan, null, jordan, ct));
        Assert.Equal(ResponseWriteOutcome.Written, await store.WriteAsync(jordan, null, jordan, ct));
        Assert.Null(await store.ReadAsync(jordan, ct));
    }

    [Fact]
    public async Task Saving_needs_a_recent_sign_in()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        var saved = await SaveAsync(session, Good);

        Assert.Equal(QuestionsErrorCodes.ReauthenticationRequired, saved.ErrorCode);
        Assert.Empty(_directory.ResponseWrites);
        Assert.Null((await MineAsync(session)).RecentSignInUntil);
    }

    public static TheoryData<SecurityAnswer[], string> BrokenRules => new()
    {
        { [new(Pool[0], "Elm Street"), new(Pool[1], "Rex the dog")], "Answer 3" },
        { [new(Pool[0], "Elm Street"), new(Pool[0], "Rex the dog"), new(Pool[2], "Springfield")], "different question" },
        { [new(Pool[0], "Elm Street"), new(Pool[1], "elm  STREET"), new(Pool[2], "Springfield")], "different answer" },
        { [new(Pool[0], "Elm"), new(Pool[1], "Rex the dog"), new(Pool[2], "Springfield")], "4 to 200" },
        { [new("What is my favourite colour?", "Blue sky"), new(Pool[1], "Rex the dog"), new(Pool[2], "Springfield")], "from the list" },
    };

    [Theory]
    [MemberData(nameof(BrokenRules))]
    public async Task Answers_that_break_a_rule_are_refused_with_the_reason(SecurityAnswer[] answers, string reason)
    {
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, answers);

        Assert.Equal(QuestionsErrorCodes.InvalidAnswers, saved.ErrorCode);
        Assert.Contains(reason, saved.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.Responses);
    }

    [Fact]
    public async Task Own_questions_are_allowed_when_the_policy_says_so()
    {
        _policy["SecurityQuestions:AllowCustomQuestions"] = "true";
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, new SecurityAnswer("  What is my favourite colour? ", "Blue sky"), Good[1], Good[2]);

        Assert.True(saved.Success, saved.ErrorMessage);
        var set = StoredResponseSet.Parse(_directory.Responses[FakeDirectory.Jordan.Sid])!;
        Assert.Equal("What is my favourite colour?", set.Responses[0].Question);
        Assert.False(set.Responses[0].AdminDefined);
        Assert.True(set.Responses[1].AdminDefined);
    }

    [Fact]
    public async Task A_list_question_with_extra_spaces_can_be_picked_as_written_or_as_shown()
    {
        _policy["SecurityQuestions:Questions:3"] = " What  was your   first car? ";
        var session = await Broker.SignInAsync(_time);

        Assert.Contains("What was your first car?", (await MineAsync(session)).Rules!.Pool);
        var verbatim = await SaveAsync(session, new SecurityAnswer(" What  was your   first car? ", "A red Mini"), Good[1], Good[2]);
        var shown = await SaveAsync(session, new SecurityAnswer("What was your first car?", "A red Mini"), Good[1], Good[2]);

        Assert.True(verbatim.Success, verbatim.ErrorMessage);
        Assert.True(shown.Success, shown.ErrorMessage);
        var set = StoredResponseSet.Parse(_directory.Responses[FakeDirectory.Jordan.Sid])!;
        Assert.Equal("What was your first car?", set.Responses[0].Question);
        Assert.True(set.Responses[0].AdminDefined);
    }

    [Fact]
    public async Task Nothing_works_while_security_questions_are_off()
    {
        _policy.Remove("SecurityQuestions:Enabled");
        var session = await Broker.SignInAsync(_time);

        Assert.False((await MineAsync(session)).Enabled);
        Assert.Equal(QuestionsErrorCodes.Disabled, (await SaveAsync(session, Good)).ErrorCode);
    }

    [Fact]
    public async Task Answers_saved_by_PWM_count_and_are_offered_an_upgrade()
    {
        _policy["SecurityQuestions:QuestionsToSet"] = "1";
        _policy["SecurityQuestions:QuestionsToAsk"] = "1";
        _directory.Responses[FakeDirectory.Jordan.Sid] =
            "0002#.#.#<ResponseSet caseInsensitive=\"true\"><response adminDefined=\"true\"><challenge>What street did you grow up on?</challenge>" +
            "<answer format=\"SHA1_SALT\" hashcount=\"3\" salt=\"Qx7GmT2pVbN9cLs4WkZ1hY8rJd3FeA6u\">B:4lqO9rymTx70qx2WtvC3bGEOrQM=</answer></response></ResponseSet>";
        var session = await Broker.SignInAsync(_time);

        var status = await MineAsync(session);

        Assert.True(status is { IsSet: true, NeedsUpgrade: true });
        Assert.Equal(["What street did you grow up on?"], status.Questions);
    }

    [Fact]
    public async Task Answers_never_reach_the_log_or_ToString()
    {
        var session = await Broker.SignInAsync(_time);
        await SaveAsync(session, Good);

        var printed = string.Join('\n', _logs.GetSnapshot().Select(record => $"{record.Message} {string.Join(' ', record.StructuredState?.Select(pair => pair.Value) ?? [])}"));
        printed += new SecurityQuestionsSaveRequest(session, Good).ToString() + string.Concat(Good.Select(answer => answer.ToString()));
        Assert.Contains("saved their security questions", printed, StringComparison.Ordinal);
        foreach (var answer in Good)
        {
            Assert.DoesNotContain(answer.Answer, printed, StringComparison.OrdinalIgnoreCase);
        }
    }
}
