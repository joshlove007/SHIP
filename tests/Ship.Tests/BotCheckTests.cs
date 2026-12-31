using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.BotCheck;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public partial class BotCheckTests : IDisposable
{
    private const string Client = "203.0.113.30";
    private static readonly ProofOfWorkSettings Quick = new(true, 10, 14, 3);
    private readonly TempDirectory _data = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 18, 12, 0, 0, TimeSpan.Zero));

    public void Dispose()
    {
        _data.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task A_solved_challenge_passes_once_and_never_again()
    {
        var checks = Create();
        var proof = BotCheckSolver.Solve((await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!);

        Assert.Equal(BotCheckOutcome.Passed, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, proof, CancellationToken.None));
        Assert.Equal(BotCheckOutcome.Replayed, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, proof, CancellationToken.None));
    }

    [Fact]
    public async Task Wrong_missing_and_badly_written_answers_are_refused()
    {
        var checks = Create();
        var challenge = (await checks.IssueAsync(BotCheckPurpose.Recovery, Client, CancellationToken.None))!;
        var right = BotCheckSolver.Counter(challenge);
        var wrong = Enumerable.Range(0, 1000).Select(i => (ulong)i).First(counter => !BotCheckService.Solves(Convert.FromHexString(challenge.NonceHex), counter, challenge.Difficulty));

        Assert.Equal(BotCheckOutcome.WrongSolution, await Verify(checks, challenge.Token, wrong.ToString(CultureInfo.InvariantCulture)));
        Assert.Equal(BotCheckOutcome.Missing, await Verify(checks, challenge.Token, null));
        Assert.Equal(BotCheckOutcome.Missing, await checks.VerifyAsync(BotCheckPurpose.Recovery, Client, null, CancellationToken.None));
        Assert.Equal(BotCheckOutcome.Malformed, await Verify(checks, challenge.Token, "0" + right.ToString(CultureInfo.InvariantCulture)));
        Assert.Equal(BotCheckOutcome.Malformed, await Verify(checks, challenge.Token, "+" + right.ToString(CultureInfo.InvariantCulture)));
        Assert.Equal(BotCheckOutcome.Malformed, await Verify(checks, challenge.Token + "A", right.ToString(CultureInfo.InvariantCulture)));
        // Still unused: none of those spent it.
        Assert.Equal(BotCheckOutcome.Passed, await Verify(checks, challenge.Token, right.ToString(CultureInfo.InvariantCulture)));
    }

    [Fact]
    public async Task An_expired_challenge_is_refused_even_when_solved()
    {
        var checks = Create();
        var proof = BotCheckSolver.Solve((await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!);

        _time.Advance(BotCheckService.Lifetime);

        Assert.Equal(BotCheckOutcome.Expired, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, proof, CancellationToken.None));
    }

    [Fact]
    public async Task A_challenge_easier_than_the_normal_difficulty_is_refused()
    {
        var checks = Create(Quick with { BaseDifficulty = 12 });
        var easy = checks.Create(BotCheckPurpose.Registration, 10, Client, Key(), _time.GetUtcNow());

        Assert.Equal(BotCheckOutcome.WrongDifficulty, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, BotCheckSolver.Solve(easy), CancellationToken.None));
    }

    [Fact]
    public async Task A_changed_challenge_or_one_from_another_address_or_form_is_refused()
    {
        var checks = Create();
        var challenge = (await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!;
        var proof = BotCheckSolver.Solve(challenge);
        var bytes = Base64Url.DecodeFromChars(challenge.Token);
        bytes[2] = 1;
        var easier = proof with { Challenge = Base64Url.EncodeToString(bytes) };
        var signedElsewhere = checks.Create(BotCheckPurpose.Registration, 10, Client, new byte[BotCheckKey.Length], _time.GetUtcNow());

        Assert.Equal(BotCheckOutcome.BadSignature, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, easier, CancellationToken.None));
        Assert.Equal(BotCheckOutcome.BadSignature, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, BotCheckSolver.Solve(signedElsewhere), CancellationToken.None));
        Assert.Equal(BotCheckOutcome.BadSignature, await checks.VerifyAsync(BotCheckPurpose.Registration, "198.51.100.1", proof, CancellationToken.None));
        Assert.Equal(BotCheckOutcome.WrongForm, await checks.VerifyAsync(BotCheckPurpose.Recovery, Client, proof, CancellationToken.None));
        Assert.Equal(BotCheckOutcome.Passed, await checks.VerifyAsync(BotCheckPurpose.Registration, Client, proof, CancellationToken.None));
    }

    [Fact]
    public async Task An_answer_accepted_before_a_restart_is_never_accepted_after_it()
    {
        var before = Create();
        var proof = BotCheckSolver.Solve((await before.IssueAsync(BotCheckPurpose.Recovery, Client, CancellationToken.None))!);
        var accepted = await before.VerifyAsync(BotCheckPurpose.Recovery, Client, proof, CancellationToken.None);

        var after = Create();
        var replayed = await after.VerifyAsync(BotCheckPurpose.Recovery, Client, proof, CancellationToken.None);
        var fresh = BotCheckSolver.Solve((await after.IssueAsync(BotCheckPurpose.Recovery, Client, CancellationToken.None))!);

        Assert.Equal(BotCheckOutcome.Passed, accepted);
        Assert.Equal(BotCheckOutcome.BadSignature, replayed);
        Assert.Equal(BotCheckOutcome.Passed, await after.VerifyAsync(BotCheckPurpose.Recovery, Client, fresh, CancellationToken.None));
    }

    [Fact]
    public async Task Turned_off_nothing_is_asked_and_nothing_is_needed()
    {
        var checks = Create(Quick with { Enabled = false });

        Assert.Null(await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None));
        Assert.True(await checks.PassesAsync(BotCheckPurpose.Registration, Client, null, CancellationToken.None));
        Assert.False(await checks.SignInNeedsCheckAsync(Client, "jane", CancellationToken.None));
    }

    [Fact]
    public async Task Difficulty_rises_with_one_address_s_requests_and_never_passes_the_highest()
    {
        var checks = Create();
        var issued = new List<int>();
        for (var i = 0; i < 40; i++)
        {
            issued.Add((await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!.Difficulty);
        }

        var other = (await checks.IssueAsync(BotCheckPurpose.Registration, "198.51.100.9", CancellationToken.None))!.Difficulty;
        _time.Advance(BotCheckTracker.VolumeWindow);
        var later = (await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!.Difficulty;

        Assert.All(issued.Take(BotCheckService.FreePerClient), difficulty => Assert.Equal(10, difficulty));
        Assert.Equal([11, 11, 11, 11, 11, 11, 12], issued.Skip(BotCheckService.FreePerClient).Take(7));
        Assert.Equal(13, issued[^1]);
        Assert.Equal(10, other);
        Assert.Equal(10, later);
    }

    [Fact]
    public void Difficulty_rises_with_everyone_s_requests_and_sign_in_failures_up_to_the_highest()
    {
        Assert.Equal(10, BotCheckService.Difficulty(Quick, 1, BotCheckService.FreeGlobal, 0));
        Assert.Equal(11, BotCheckService.Difficulty(Quick, 1, BotCheckService.FreeGlobal + 1, 0));
        Assert.Equal(12, BotCheckService.Difficulty(Quick, 1, (BotCheckService.FreeGlobal * 2) + 1, 0));
        Assert.Equal(11, BotCheckService.Difficulty(Quick, 1, 1, 2));
        Assert.Equal(14, BotCheckService.Difficulty(Quick, int.MaxValue, int.MaxValue, long.MaxValue));
    }

    [Fact]
    public async Task Sign_in_asks_after_failures_from_one_address_or_for_one_username_however_it_is_written()
    {
        var checks = Create();
        for (var i = 0; i < Quick.SignInAfterFailures; i++)
        {
            checks.SignInFailed($"198.51.100.{i}", i % 2 == 0 ? "EXAMPLE\\Jane.Doe" : "jane.doe@example.com");
        }

        Assert.True(await checks.SignInNeedsCheckAsync("192.0.2.1", "jane.doe", CancellationToken.None));
        Assert.False(await checks.SignInNeedsCheckAsync("192.0.2.1", "kim", CancellationToken.None));

        for (var i = 0; i < Quick.SignInAfterFailures + 4; i++)
        {
            checks.SignInFailed(Client, $"someone{i}");
        }

        Assert.True(await checks.SignInNeedsCheckAsync(Client, null, CancellationToken.None));
        Assert.Equal(12, (await checks.IssueAsync(BotCheckPurpose.SignIn, Client, CancellationToken.None))!.Difficulty);
        checks.SignedIn("jane.doe");
        Assert.False(await checks.SignInNeedsCheckAsync("192.0.2.1", "jane.doe", CancellationToken.None));
    }

    [Fact]
    public async Task Asking_on_every_sign_in_still_makes_the_check_harder_as_failures_pile_up()
    {
        var checks = Create(Quick with { SignInAfterFailures = 0 });
        var first = (await checks.IssueAsync(BotCheckPurpose.SignIn, Client, CancellationToken.None))!.Difficulty;
        for (var i = 0; i < 4; i++)
        {
            checks.SignInFailed(Client, $"someone{i}");
        }

        Assert.Equal(10, first);
        Assert.Equal(12, (await checks.IssueAsync(BotCheckPurpose.SignIn, Client, CancellationToken.None))!.Difficulty);
        Assert.Equal(10, (await checks.IssueAsync(BotCheckPurpose.Registration, Client, CancellationToken.None))!.Difficulty);
    }

    [Fact]
    public async Task A_password_try_without_a_session_needs_a_proof_only_after_failures_and_counts_a_refusal()
    {
        var checks = Create();
        var asked = 0;
        Task<BotCheckProof?> NoProof()
        {
            asked++;
            return Task.FromResult<BotCheckProof?>(null);
        }

        var quiet = await checks.AdmitsPasswordTryAsync(Client, "jane", NoProof, CancellationToken.None);
        for (var i = 0; i < Quick.SignInAfterFailures; i++)
        {
            checks.SignInFailed("198.51.100.7", "jane");
        }

        var refused = new List<bool>();
        for (var i = 0; i < Quick.SignInAfterFailures; i++)
        {
            refused.Add(await checks.AdmitsPasswordTryAsync(Client, "jane", NoProof, CancellationToken.None));
        }

        var proof = BotCheckSolver.Solve((await checks.IssueAsync(BotCheckPurpose.SignIn, Client, CancellationToken.None))!);
        var solved = await checks.AdmitsPasswordTryAsync(Client, "jane", () => Task.FromResult<BotCheckProof?>(proof), CancellationToken.None);

        Assert.True(quiet);
        Assert.Equal([false, false, false], refused);
        Assert.Equal(Quick.SignInAfterFailures, asked);
        Assert.True(await checks.SignInNeedsCheckAsync(Client, "kim", CancellationToken.None));
        Assert.True(solved);
    }

    [Fact]
    public async Task Sign_in_after_failures_needs_a_solved_check_and_says_only_that_the_details_did_not_work()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: QuickPolicy());
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        for (var i = 0; i < 3; i++)
        {
            (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", "wrong-password")).Dispose();
        }

        using var unchecked_ = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);
        using var unknown = await PortalWithBroker.PostSignInAsync(browser, "nobody.here", FakeDirectory.Password);
        var page = await browser.GetStringAsync(new Uri("/signin?error=invalid_credentials&check=1", UriKind.Relative), ct);
        using var solved = await PostSolvedSignInAsync(browser, page, page, "jordan.langley", FakeDirectory.Password, ct);
        using var second = portal.CreateBrowser();
        var secondPage = await second.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        using var replayed = await PostSolvedSignInAsync(second, page, secondPage, "jordan.langley", FakeDirectory.Password, ct);

        Assert.Equal("/signin?error=invalid_credentials&check=1", unchecked_.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=invalid_credentials&check=1", unknown.Headers.Location?.OriginalString);
        Assert.Contains("Checking your browser", page, StringComparison.Ordinal);
        Assert.Contains("<noscript>", page, StringComparison.Ordinal);
        Assert.Equal("/", solved.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=invalid_credentials&check=1", replayed.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Sign_in_before_any_failures_needs_no_check()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: QuickPolicy());
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);

        Assert.DoesNotContain("data-ship-bot-check", page, StringComparison.Ordinal);
        Assert.Equal("/", signIn.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Recovery_starts_only_with_a_solved_check_and_refuses_everyone_alike_without_one()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: QuickPolicy(new() { ["Recovery:Enabled"] = "true" }), brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        var known = await recovery.StartAsync(Client, "jordan.langley", "portal-session-0123456789", null, ct);
        var unknown = await recovery.StartAsync(Client, "nobody.here", "portal-session-0123456789", null, ct);
        var proof = await BotCheckSolver.SolveAsync(portal, BotCheckPurpose.Recovery, Client);
        var started = await recovery.StartAsync(Client, "jordan.langley", "portal-session-0123456789", proof, ct);
        var again = await recovery.StartAsync(Client, "jordan.langley", "portal-session-0123456789", proof, ct);

        Assert.Equal((BrokerErrorCodes.Denied, ShipText.SomethingWentWrong), (known.ErrorCode, known.ErrorMessage));
        Assert.Equal((known.ErrorCode, known.ErrorMessage), (unknown.ErrorCode, unknown.ErrorMessage));
        Assert.NotNull(started.Value);
        Assert.Equal(BrokerErrorCodes.Denied, again.ErrorCode);
        await mailer.NextAsync();
        Assert.Equal(1, await mailer.CountAfterSettlingAsync(1));
    }

    [Fact]
    public async Task Registration_creates_nothing_and_sends_no_mail_without_a_solved_check()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: QuickPolicy(new()
            {
                ["Registration:Enabled"] = "true",
                ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
                ["Registration:UpnSuffix"] = "example.test",
            }),
            brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var registration = portal.Factory.Services.GetRequiredService<RegistrationClient>();
        var ct = TestContext.Current.CancellationToken;
        var request = new RegistrationRequest(
            "Ann", null, "Smith", "ann@personal.example", "(555) 123-4567", "123 Pine St", "Springfield", "IL", "62701", "US", "Str0ng-Passw0rd!");

        var refused = await registration.RegisterAsync(request, Client, null, ct);
        var noCode = await registration.SendEmailCodeAsync(request.RecoveryEmail, "portal-session-0123456789", Client, new BotCheckProof("x", "1"), ct);
        var mailed = await mailer.CountAfterSettlingAsync();
        var created = await registration.RegisterAsync(request, Client, await BotCheckSolver.SolveAsync(portal, BotCheckPurpose.Registration, Client), ct);

        Assert.Equal(BrokerErrorCodes.Denied, refused.ErrorCode);
        Assert.Equal(BrokerErrorCodes.Denied, noCode.ErrorCode);
        Assert.Equal(0, mailed);
        Assert.Equal("ann.smith", created.Value?.SamAccountName);
    }

    [Fact]
    public async Task A_bot_check_section_that_breaks_its_rules_keeps_the_check_on()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>
        {
            ["Recovery:Enabled"] = "true",
            ["ProofOfWork:Enabled"] = "false",
            ["ProofOfWork:BaseDifficulty"] = "20",
            ["ProofOfWork:MaxDifficulty"] = "12",
        });
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var settings = await portal.Factory.Services.GetRequiredService<IBotCheckSettings>().GetAsync(TestContext.Current.CancellationToken);

        var started = await recovery.StartAsync(Client, "jordan.langley", "portal-session-0123456789", null, TestContext.Current.CancellationToken);

        Assert.Equal(BrokerBotCheckSettings.Defaults, settings);
        Assert.Equal(BrokerErrorCodes.Denied, started.ErrorCode);
    }

    private static Dictionary<string, string?> QuickPolicy(Dictionary<string, string?>? more = null)
    {
        var policy = new Dictionary<string, string?>
        {
            ["ProofOfWork:BaseDifficulty"] = "10",
            ["ProofOfWork:MaxDifficulty"] = "12",
        };
        foreach (var (name, value) in more ?? [])
        {
            policy[name] = value;
        }

        return policy;
    }

    /// <param name="page">The sign-in page whose challenge to solve.</param>
    /// <param name="formPage">The page <paramref name="browser"/> loaded, for its antiforgery token.</param>
    private static async Task<HttpResponseMessage> PostSolvedSignInAsync(HttpClient browser, string page, string formPage, string username, string password, CancellationToken ct)
    {
        var html = WebUtility.HtmlDecode(page);
        var challenge = new BotChallenge(
            ChallengeToken().Match(html).Groups[1].Value, Nonce().Match(html).Groups[1].Value, int.Parse(Difficulty().Match(html).Groups[1].Value, CultureInfo.InvariantCulture), default, default);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(formPage),
            ["username"] = username,
            ["password"] = password,
            ["botCheck"] = challenge.Token,
            ["botCheckSolution"] = BotCheckSolver.Counter(challenge).ToString(CultureInfo.InvariantCulture),
        });
        return await browser.PostAsync(new Uri("/auth/signin", UriKind.Relative), content, ct);
    }

    private static Task<BotCheckOutcome> Verify(BotCheckService checks, string token, string? counter) =>
        checks.VerifyAsync(BotCheckPurpose.Recovery, Client, new BotCheckProof(token, counter), CancellationToken.None);

    private byte[] Key() => new BotCheckKey(_data.Path, NullLogger<BotCheckKey>.Instance).Get();

    private BotCheckService Create(ProofOfWorkSettings? settings = null) => new(
        new FixedSettings(settings ?? Quick), new BotCheckKey(_data.Path, NullLogger<BotCheckKey>.Instance),
        new BotCheckTracker(_time, NullLogger<BotCheckTracker>.Instance), _time, NullLogger<BotCheckService>.Instance);

    [GeneratedRegex("name=\"botCheck\" value=\"([^\"]+)\"")]
    private static partial Regex ChallengeToken();

    [GeneratedRegex("data-ship-bot-check=\"([0-9a-f]{32})\"")]
    private static partial Regex Nonce();

    [GeneratedRegex("data-difficulty=\"([0-9]+)\"")]
    private static partial Regex Difficulty();

    private sealed class FixedSettings(ProofOfWorkSettings settings) : IBotCheckSettings
    {
        public ValueTask<ProofOfWorkSettings> GetAsync(CancellationToken cancellationToken) => ValueTask.FromResult(settings);
    }
}
