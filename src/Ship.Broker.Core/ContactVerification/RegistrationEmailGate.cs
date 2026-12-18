using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Registration;
using Ship.Channel;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>What the two anonymous steps of confirming a registrant's recovery email share: availability, keys and timing.</summary>
public sealed partial class RegistrationEmailGate(
    IOptionsMonitor<RegistrationPolicy> policy,
    IBrokerMailer mailer,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<RegistrationEmailGate> logger)
{
    public const string CodePurpose = "registration-email";

    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _recent = new(StringComparer.Ordinal);

    /// <summary>Null when codes can be sent and checked now; otherwise the refusal, after logging why.</summary>
    public BrokerResponse? RefuseIfUnavailable(BrokerRequest request, out RegistrationPolicy settings)
    {
        ArgumentNullException.ThrowIfNull(request);
        settings = policy.CurrentValue;
        if (!settings.IsAvailable)
        {
            LogUnavailable(logger, request.Operation, "registration is turned off or its settings can't be used");
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.Disabled, "New accounts can't be created here. Ask an administrator.");
        }

        var reason = settings.VerifyRecoveryEmail != VerificationMode.Required ? "Registration:VerifyRecoveryEmail is off"
            : !mailer.IsConfigured ? "mail isn't configured on the broker"
            : null;
        if (reason is null)
        {
            return null;
        }

        LogUnavailable(logger, request.Operation, reason);
        return BrokerResponse.Fail(request.Id, ContactVerificationErrorCodes.Unavailable,
            "Email can't be sent right now, so new accounts can't be created. Try again later, or ask an administrator.");
    }

    /// <summary>Codes are kept per portal session, so only the browser that asked for one can use it.</summary>
    public static string SessionKey(string portalSessionId) =>
        "session:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId)));

    /// <summary>
    /// Records a request for a code to <paramref name="address"/> from this portal session; false when the same session asked
    /// for the same address less than <see cref="OneTimeCodeService.ResendCooldown"/> ago (or the table is full). This only
    /// looks at the session's own requests, never at whether a code went out, so the answer says nothing about the
    /// address's hourly limit or anyone else's use of it.
    /// </summary>
    public bool TryBeginRequest(string portalSessionId, string address)
    {
        var key = SessionKey(portalSessionId) + "|" + ContactCodeThrottle.AddressKey(address);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_recent.TryGetValue(key, out var last) && last + OneTimeCodeService.ResendCooldown > now)
            {
                return false;
            }

            if (!_recent.ContainsKey(key) && _recent.Count >= MaxTracked)
            {
                foreach (var stale in _recent.Where(entry => entry.Value + OneTimeCodeService.ResendCooldown <= now).Select(entry => entry.Key).ToList())
                {
                    _recent.Remove(stale);
                }

                if (_recent.Count >= MaxTracked)
                {
                    return false;
                }
            }

            _recent[key] = now;
            return true;
        }
    }

    public long Now() => timeProvider.GetTimestamp();

    /// <summary>Waits until <see cref="BrokerOperationOptions.MinimumFailureDuration"/> has passed since <paramref name="started"/>.</summary>
    public async Task HoldUntilFloorAsync(long started, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 5116, Level = LogLevel.Warning, Message = "Confirming a registrant's recovery email ({Operation}) refused: {Reason}.")]
    private static partial void LogUnavailable(ILogger logger, string operation, string reason);
}
