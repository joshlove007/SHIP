using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Notices, when the broker starts with authenticator apps turned on, that the authenticator key doesn't exist. That's
/// expected before anyone set one up, but after a rebuilt DC (or the data folder discarded as untrusted) everyone's
/// authenticators were lost with it, so it's logged and shown in Settings for an admin to check who had one.
/// </summary>
public sealed partial class AuthenticatorKeyCheck(
    IAuthenticatorKey key, IOptionsMonitor<AuthenticatorPolicy> policy, ILogger<AuthenticatorKeyCheck> logger) : ISettingsNotice
{
    private int _checked;

    public bool MissingAtStart { get; private set; }

    public string Section => AuthenticatorPolicy.SectionName;

    public string? Warning => MissingAtStart
        ? $"When SHIP started, there was no authenticator key {key.Status.Location}. If nobody had set up an authenticator app " +
          "yet, that's expected. Otherwise their authenticators were lost with it (a rebuilt server, or a data folder that was " +
          "discarded or restored without the key): those accounts are refused at sign-in when the portal remembers them " +
          "(event 1208), and anyone it doesn't remember can sign in with just a password. Check who used one, reset them in " +
          "the admin console, and have them set up again."
        : null;

    /// <summary>Checks once, when the broker starts serving requests.</summary>
    public void AtStart()
    {
        if (Interlocked.Exchange(ref _checked, 1) != 0)
        {
            return;
        }

        var status = key.Status;
        if (status is { Persistent: true, CreatedAt: null } && policy.CurrentOrNull() is { Enabled: true })
        {
            MissingAtStart = true;
            LogMissing(logger, status.Location);
        }
    }

    [LoggerMessage(EventId = 1222, Level = LogLevel.Warning, Message = "Authenticator apps are turned on but there is no authenticator key {Location}. If anyone had set one up, it was lost with the key: check who used one and reset them in the admin console.")]
    private static partial void LogMissing(ILogger logger, string location);
}