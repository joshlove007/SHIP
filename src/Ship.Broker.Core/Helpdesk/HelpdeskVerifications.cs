using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The caller checks that passed, kept in memory only, per helpdesk user and target account: a check one helpdesk user did
/// never counts for another, or for another account. Each counts for <see cref="HelpdeskPolicy.VerificationLifetime"/> as
/// it is when the check is used (so shortening it applies at once), and never past the expiry it got when it passed.
/// </summary>
public sealed class HelpdeskVerifications(TimeProvider timeProvider)
{
    internal const int MaxTracked = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<(string Helpdesk, string Target), Dictionary<HelpdeskVerificationMethod, HelpdeskVerification>> _passed = [];

    /// <summary>Records a passed check. False (nothing recorded) when the table is full of live checks, so the action stays refused.</summary>
    public bool Record(string helpdeskSid, string targetSid, HelpdeskVerificationMethod method, TimeSpan lifetime)
    {
        ArgumentException.ThrowIfNullOrEmpty(helpdeskSid);
        ArgumentException.ThrowIfNullOrEmpty(targetSid);
        var now = timeProvider.GetUtcNow();
        var key = Key(helpdeskSid, targetSid);
        lock (_gate)
        {
            if (!_passed.TryGetValue(key, out var methods))
            {
                if (_passed.Count >= MaxTracked && !PruneExpired(now))
                {
                    return false;
                }

                _passed[key] = methods = [];
            }

            methods[method] = new HelpdeskVerification(method, now, now + lifetime);
            return true;
        }
    }

    /// <summary>The checks that still count for this helpdesk user and account under <paramref name="lifetime"/>.</summary>
    public IReadOnlyList<HelpdeskVerification> Current(string helpdeskSid, string targetSid, TimeSpan lifetime)
    {
        ArgumentException.ThrowIfNullOrEmpty(helpdeskSid);
        ArgumentException.ThrowIfNullOrEmpty(targetSid);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_passed.TryGetValue(Key(helpdeskSid, targetSid), out var methods))
            {
                return [];
            }

            return
            [
                .. methods.Values
                    .Select(passed => passed with { ExpiresAt = Min(passed.ExpiresAt, passed.VerifiedAt + lifetime) })
                    .Where(passed => passed.ExpiresAt > now)
                    .OrderBy(passed => passed.VerifiedAt),
            ];
        }
    }

    private static (string, string) Key(string helpdeskSid, string targetSid) => (helpdeskSid.ToUpperInvariant(), targetSid.ToUpperInvariant());

    /// <summary>
    /// Whether <paramref name="passed"/> is enough for <paramref name="action"/> under <paramref name="policy"/> as it is now (a
    /// method turned off since doesn't count), and how, for the event log.
    /// </summary>
    public static (bool Satisfied, string How) Satisfies(HelpdeskPolicy policy, HelpdeskAction action, IReadOnlyList<HelpdeskVerification> passed)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(passed);
        if (policy.RuleFor(action) == HelpdeskVerificationRule.NotNeeded)
        {
            return (true, "no check of the caller is needed for this");
        }

        var accepted = policy.AcceptedFor(action);
        return passed.FirstOrDefault(check => accepted.Contains(check.Method)) is { } used
            ? (true, "the caller was checked with " + Describe(used.Method))
            : (false, "the caller wasn't checked in a way that counts for this");
    }

    /// <summary>"a code sent to their recovery email", for the event log and messages.</summary>
    public static string Describe(HelpdeskVerificationMethod method) => method switch
    {
        HelpdeskVerificationMethod.EmailCode => "a code sent to their recovery email",
        HelpdeskVerificationMethod.Authenticator => "a code from their authenticator app",
        HelpdeskVerificationMethod.SecurityQuestions => "their security questions",
        _ => "their manager's approval",
    };

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

    /// <returns>True if room was made.</returns>
    private bool PruneExpired(DateTimeOffset now)
    {
        foreach (var (key, methods) in _passed.ToList())
        {
            foreach (var method in methods.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToList())
            {
                methods.Remove(method);
            }

            if (methods.Count == 0)
            {
                _passed.Remove(key);
            }
        }

        return _passed.Count < MaxTracked;
    }
}
