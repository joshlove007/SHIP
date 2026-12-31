using Ship.Portal.History;

namespace Ship.Tests;

/// <summary>What the Activity table leaves out of an event's text.</summary>
public class ActivityTextTests
{
    [Theory]
    [InlineData(
        "Admin ann.example: dc3.example.test didn't give bob.locked (00000000-0000-0000-0000-000000000002)'s sign-ins: It couldn't be reached. (InvalidOperationException: The LDAP server is unavailable.).",
        "Admin ann.example: dc3.example.test didn't give bob.locked's sign-ins: It couldn't be reached. (The LDAP server is unavailable.).")]
    [InlineData("jordan.langley was sent a security notice: NewSignIn.", "jordan.langley was sent a security notice: new sign in.")]
    [InlineData("Security notice (AuthenticatorAdded) for ann.example not sent: no email.", "Security notice (authenticator added) for ann.example not sent: no email.")]
    [InlineData(
        "Stale account cleanup (Schedule, ReportOnly) finished: 11 found. Report 3f2b8c1e-9a4d-4f6b-8e2a-1c5d7e9f0a1b.",
        "Stale account cleanup (scheduled, report only) finished: 11 found.")]
    [InlineData("Password expiry reminders (Schedule): 0 to send.", "Password expiry reminders (scheduled): 0 to send.")]
    [InlineData("ann.example set up an authenticator app (stored in BrokerFiles, Ship format).", "ann.example set up an authenticator app.")]
    [InlineData("Sign-in finished with an authenticator code for jordan.langley.", "Sign-in finished with an authenticator code for jordan.langley.")]
    public void Technical_details_are_left_out_of_the_text_an_admin_reads(string logged, string shown) =>
        Assert.Equal(shown, ActivityText.Plain(logged));
}
