using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Questions;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class QuestionsPortalTests
{
    private const string PortalSession = "portal-session-0123456789";
    private const string Client = "203.0.113.5";

    private static readonly Dictionary<string, string> Answers = new(StringComparer.Ordinal)
    {
        ["What street did you grow up on?"] = "Elm Street",
        ["What was the name of your first pet?"] = "Rex",
        ["In what city were you born?"] = "Springfield",
    };

    private static Dictionary<string, string?> Policy(bool questionsOnly = false, bool prompt = false) => new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:EmailCode"] = questionsOnly ? "Off" : "Required",
        ["Recovery:SecurityQuestions"] = questionsOnly ? "Required" : "Off",
        ["SecurityQuestions:Enabled"] = "true",
        ["SecurityQuestions:PromptAfterSignIn"] = prompt ? "true" : "false",
    };

    private static async Task<PortalWithBroker> StartAsync(Dictionary<string, string?> policy, FixedPepper pepper) =>
        await PortalWithBroker.StartAsync(policy: policy, brokerServices: services =>
        {
            services.AddSingleton<IBrokerMailer>(new FakeMailer());
            services.AddSingleton<IAnswerPepper>(pepper);
        });

    [Fact]
    public async Task Security_questions_reset_a_password_through_the_portal_without_email()
    {
        var pepper = new FixedPepper(9);
        await using var portal = await StartAsync(Policy(questionsOnly: true), pepper);
        portal.Directory.Responses[FakeDirectory.Jordan.Sid] = ShipResponseSet.Create(
            [.. Answers.Select(pair => (pair.Key, true, pair.Value))], true, DateTimeOffset.UtcNow, pepper, TestBroker.AnswerHashIterations);
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        var started = await recovery.StartAsync(Client, "jordan.langley", PortalSession, await BotCheckSolver.SolveAsync(portal, Ship.Portal.BotCheck.BotCheckPurpose.Recovery, Client), ct);
        var questions = await recovery.QuestionsAsync(Client, "jordan.langley", PortalSession, ct);
        var answered = await recovery.AnswerAsync(Client, "jordan.langley",
            [.. questions.Value!.Questions.Select(question => new RecoveryAnswer(question.Text, Answers[question.Text]))], PortalSession, ct);
        var reset = await recovery.ResetAsync(Client, answered.Value!.ResetToken!, PortalSession, "Brand-New-Secret-42", ct);

        Assert.True(started.Value is { CodeOffered: false, QuestionsOffered: true });
        Assert.Equal("jordan.langley", reset.Value?.SamAccountName);
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", "Brand-New-Secret-42");
        Assert.Equal("/", signIn.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task My_profile_shows_the_security_questions_card_and_home_nudges_users_without_answers()
    {
        await using var portal = await StartAsync(Policy(prompt: true), new FixedPepper(9));
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);

        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Contains("Security questions", profile, StringComparison.Ordinal);
        Assert.Contains("Not set up", profile, StringComparison.Ordinal);
        Assert.Contains("Set up your security questions", home, StringComparison.Ordinal);

        // "Can I get back in?": what's set up (a recovery email), and what the policy asks for that's missing.
        var recovery = System.Net.WebUtility.HtmlDecode(profile);
        Assert.Contains("You've set up 1 way to prove it's you", recovery, StringComparison.Ordinal);
        Assert.Contains("Your organization asks you to finish setting up what's marked below.", recovery, StringComparison.Ordinal);
        Assert.Contains("href=\"/me#questions\"", home, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_security_questions_turned_on_neither_the_card_nor_the_nudge_appears()
    {
        var policy = Policy(prompt: true);
        policy.Remove("SecurityQuestions:Enabled");
        await using var portal = await StartAsync(policy, new FixedPepper(9));
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);

        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.DoesNotContain("Security questions", profile, StringComparison.Ordinal);
        Assert.DoesNotContain("Set up your security questions", home, StringComparison.Ordinal);
    }
}
