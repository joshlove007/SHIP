using Ship.Portal.Broker;

namespace Ship.Tests.Hosting;

public class RegistrationPageTests
{
    private static readonly Dictionary<string, string?> Enabled = new()
    {
        ["Registration:Enabled"] = "true",
        ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
        ["Registration:UpnSuffix"] = "example.test",
    };

    [Fact]
    public async Task The_form_is_offered_when_the_broker_allows_registration()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled);
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/register", UriKind.Relative), ct);
        var signIn = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);

        Assert.Contains("Password Reset Email", page, StringComparison.Ordinal);
        Assert.Contains("Not your domain @example.test email", page, StringComparison.Ordinal);
        Assert.Contains("Street Address (House Number and Street Name)", page, StringComparison.Ordinal);
        Assert.Contains("At least 10 characters", page, StringComparison.Ordinal);
        Assert.Contains("href=\"/register\"", signIn, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_form_is_replaced_by_an_explanation_when_registration_is_off()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var page = await browser.GetStringAsync(new Uri("/register", UriKind.Relative), ct);
        var signIn = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);

        Assert.Contains("Creating an account here is turned off", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Password Reset Email", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/register\"", signIn, StringComparison.Ordinal);
    }

    [Fact]
    public void Each_client_gets_a_limited_number_of_attempts()
    {
        using var limiter = new RegistrationLimiter();

        var allowed = Enumerable.Range(0, RegistrationLimiter.PermitLimit).Count(_ => limiter.TryAcquire("203.0.113.7"));

        Assert.Equal(RegistrationLimiter.PermitLimit, allowed);
        Assert.False(limiter.TryAcquire("203.0.113.7"));
        Assert.True(limiter.TryAcquire("198.51.100.20"));
    }
}
