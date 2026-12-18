using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// "Test the breach check" on the Password rules settings: looks up a password every breach list has ("password") with the
/// saved settings, so an admin can see the service answers or the hash file can be searched.
/// </summary>
public sealed partial class BreachCheckTestAction(
    IOptionsMonitor<PasswordRulesPolicy> policy, BreachedPasswords breaches, ILogger<BreachCheckTestAction> logger) : ISettingsAction
{
    public const string Key = "test-breach-check";

    // In every breach list there is, so a working check always finds it.
    private const string KnownBreachedPassword = "password";

    public string Section => PasswordRulesPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Test the breach check", "Looks up a password that's in every breach list, with the saved settings, to show the check works.");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var name = admin.Account.SamAccountName;
        if (policy.CurrentOrNull() is not { } rules)
        {
            return new SettingsActionResult(false, "The password rules can't be used right now. Fix them first.");
        }

        if (rules.BreachCheck == BreachCheckMode.Off)
        {
            return new SettingsActionResult(false, "The breach check is off. Choose online or offline and save first.");
        }

        var lookup = await breaches.LookupAsync(KnownBreachedPassword, rules, cancellationToken);
        var (worked, message) = lookup switch
        {
            { Count: > 0 } found => (true, string.Create(CultureInfo.InvariantCulture,
                $"It works: a well-known breached password was found, seen {found.Count:N0} times.")),
            { Count: 0 } => (false, rules.BreachCheck == BreachCheckMode.Offline
                ? "The file was searched but a well-known breached password wasn't in it. Check it's the SHA-1 file from the downloader, sorted by hash."
                : "The service answered but didn't list a well-known breached password, which it should."),
            _ => (false, $"The check couldn't be done: {lookup.Failure}"),
        };
        LogTested(logger, name, rules.BreachCheck, worked ? "works" : "doesn't work: " + message);
        return new SettingsActionResult(worked, message);
    }

    [LoggerMessage(EventId = 1304, Level = LogLevel.Information, Message = "Admin {Admin} tested the {Mode} breached-password check: it {Result}.")]
    private static partial void LogTested(ILogger logger, string admin, BreachCheckMode mode, string result);
}
