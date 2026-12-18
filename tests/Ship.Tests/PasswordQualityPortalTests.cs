using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ship.Channel;
using Ship.Portal.Components.Common;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

public class PasswordQualityPortalTests
{
    private static readonly Dictionary<string, string?> Rules = new()
    {
        ["PasswordRules:MinimumLength"] = "14",
        ["PasswordRules:RejectAccountNames"] = "true",
        ["PasswordRules:BannedWords:0"] = "Contoso",
        ["PasswordRules:BreachCheck"] = "Online",
    };

    private static readonly PasswordPolicy Policy = FakeDirectory.Policy with
    {
        Quality = new PasswordQualityRules(14, 3, 3, true, true, ChecksBannedWords: true, ChecksBreaches: true, PasswordRuleMode.Warn),
    };

    [Fact]
    public async Task The_change_password_page_lists_SHIPs_rules_without_giving_away_the_banned_words()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Rules, brokerServices: services => services.AddSingleton<Ship.Broker.Core.PasswordQuality.IPwnedPasswordsRange>(new FakePwnedPasswords()));
        using var browser = portal.CreateBrowser();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/password", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("At least 14 characters", page, StringComparison.Ordinal);
        Assert.DoesNotContain("At least 10 characters", page, StringComparison.Ordinal);
        Assert.Contains("Hasn't appeared in a known data breach (checked when you submit)", page, StringComparison.Ordinal);
        Assert.Contains("Doesn't contain a word your organization doesn't allow", page, StringComparison.Ordinal);
        Assert.DoesNotContain("contoso", page, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Rules_the_broker_cant_use_keep_new_password_forms_from_submitting()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["PasswordRules:MaxCharacterRun"] = "1" });
        using var browser = portal.CreateBrowser();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/password", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("SHIP couldn't load your domain's password rules", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_checklist_shows_the_brokers_refusal_until_the_password_changes_and_a_strength_meter()
    {
        var refusal = new PasswordRefusal("Breached-Pass-77", [new PasswordProblem(PasswordProblemCodes.Breached, "This password has appeared in a known data breach.")]);
        var refused = new PasswordCheck(Policy, "Breached-Pass-77", "josh.lovelace", "Josh Lovelace", Confirm: "Breached-Pass-77") { Refusal = refusal };
        var changed = refused with { Password = "Quiet-Rivers-Glow-7x", Confirm = "Quiet-Rivers-Glow-7x" };

        var html = await RenderAsync(refused);

        Assert.Contains("This password has appeared in a known data breach.", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Hasn't appeared in a known data breach", html, StringComparison.Ordinal);
        Assert.Contains("role=\"meter\"", html, StringComparison.Ordinal);
        Assert.Contains("aria-valuetext=\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Breached-Pass-77", html, StringComparison.Ordinal);
        Assert.False(refused.AllMet);
        Assert.True(changed.AllMet);
        Assert.Empty(changed.Refused);
        Assert.DoesNotContain("Breached", refusal.ToString(), StringComparison.Ordinal);

        // A check that couldn't be done is about the moment, so the same password can be sent again.
        var notChecked = refused with { Refusal = refusal with { Problems = [new PasswordProblem(PasswordProblemCodes.BreachCheckUnavailable, "Try again in a few minutes.")] } };
        Assert.True(notChecked.AllMet);
        Assert.Single(notChecked.Refused);
    }

    [Fact]
    public void A_refusal_for_the_names_lasts_only_while_the_names_are_the_same()
    {
        // Signed out, the page doesn't know the account, so only the broker can say a name is in the password.
        var check = new PasswordCheck(Policy, "Montgomery-Quiet-Glow-7", Confirm: "Montgomery-Quiet-Glow-7") { Names = "montgomery.smith" };
        var refusal = check.Refuse("Montgomery-Quiet-Glow-7",
            [new PasswordProblem(PasswordProblemCodes.AccountName, "Leave out the username and names."), new PasswordProblem(PasswordProblemCodes.BannedWord, "Not that word.")]);
        var refused = check with { Refusal = refusal };
        var otherUser = refused with { Names = "ann.example" };

        Assert.Equal([PasswordProblemCodes.AccountName, PasswordProblemCodes.BannedWord], refused.Refused.Select(problem => problem.Code));
        Assert.False(refused.AllMet);
        Assert.Equal([PasswordProblemCodes.BannedWord], otherUser.Refused.Select(problem => problem.Code));

        var nameOnly = otherUser with { Refusal = refusal with { Problems = [refusal.Problems[0]] } };
        Assert.Empty(nameOnly.Refused);
        Assert.True(nameOnly.AllMet);
    }

    [Theory]
    [InlineData(PasswordRuleMode.Warn, true)]
    [InlineData(PasswordRuleMode.Enforce, false)]
    [InlineData(PasswordRuleMode.Off, true)]
    public void On_an_admin_reset_SHIPs_rules_follow_the_policy_for_admins(PasswordRuleMode mode, bool canSubmit)
    {
        var policy = Policy with { Quality = Policy.Quality! with { AdminResets = mode } };

        var check = new PasswordCheck(policy, "Short-Pass-77", "ann.example", "Ann Example", ForSomeoneElse: true) { AsksTwice = false };

        Assert.Equal(canSubmit, check.AllMet);
        Assert.Equal(mode == PasswordRuleMode.Warn, check.QualityWarnsOnly);
        Assert.Equal(mode != PasswordRuleMode.Off, check.Rules.Any(rule => rule.Description == "At least 14 characters"));
    }

    private static async Task<string> RenderAsync(PasswordCheck check)
    {
        using var factory = new PortalFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost/password");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        return WebUtility.HtmlDecode(await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<PasswordChecklist>(ParameterView.FromDictionary(new Dictionary<string, object?> { ["Check"] = check }))).ToHtmlString()));
    }
}
