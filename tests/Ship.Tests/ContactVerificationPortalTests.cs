using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.BotCheck;
using Ship.Portal.Broker;
using Ship.Portal.Profile;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class ContactVerificationPortalTests
{
    private const string PortalSession = "portal-session-0123456789";
    private const string Client = "203.0.113.20";

    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Profile:VerifyRecoveryEmail"] = "Required",
        ["Registration:Enabled"] = "true",
        ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
        ["Registration:UpnSuffix"] = "example.test",
        ["Registration:VerifyRecoveryEmail"] = "Required",
    };

    [Fact]
    public async Task A_new_recovery_email_is_confirmed_with_a_code_through_the_portal()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        var profiles = scope.ServiceProvider.GetRequiredService<ProfileEditingClient>();
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, PortalSession)], "test"));

        var sent = await profiles.SendRecoveryEmailCodeAsync(user, "jordan@new.example", ct);
        var code = FakeMailer.CodeIn(await mailer.NextAsync());
        var wrong = await profiles.ConfirmRecoveryEmailAsync(user, "jordan@new.example", code == "00000000" ? "11111111" : "00000000", null, ct);
        var confirmed = await profiles.ConfirmRecoveryEmailAsync(user, "jordan@new.example", code, null, ct);
        var profile = (await broker.GetMyProfileAsync(user, ct)).Value!;

        Assert.Equal("jordan@new.example", sent.Value?.Address);
        Assert.Equal("That code didn't work. Check the latest email we sent, or ask for a new code.", ProfileEditingClient.Explain(wrong));
        Assert.NotNull(confirmed.Value);
        Assert.Equal("jordan@new.example", profile.RecoveryEmail);
    }

    [Fact]
    public async Task Registration_confirms_the_recovery_email_before_the_account_is_created()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var registration = portal.Factory.Services.GetRequiredService<RegistrationClient>();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var request = new RegistrationRequest(
            "Ann", null, "Smith", "ann@personal.example", "(555) 123-4567", "123 Pine St", "Springfield", "IL", "62701", "US", "Str0ng-Passw0rd!");

        var page = await browser.GetStringAsync(new Uri("/register", UriKind.Relative), ct);
        await registration.SendEmailCodeAsync(request.RecoveryEmail, PortalSession, Client, await BotCheckSolver.SolveAsync(portal, BotCheckPurpose.Registration, Client), ct);
        var proof = (await registration.ConfirmEmailAsync(request.RecoveryEmail, FakeMailer.CodeIn(await mailer.NextAsync()), PortalSession, ct)).Value!;
        var created = await registration.RegisterAsync(
            request with { EmailProof = proof.Proof, PortalSessionId = PortalSession }, Client, await BotCheckSolver.SolveAsync(portal, BotCheckPurpose.Registration, Client), ct);

        Assert.Contains("email it a code now to confirm it", page, StringComparison.Ordinal);
        Assert.Equal("ann.smith", created.Value?.SamAccountName);
    }
}
