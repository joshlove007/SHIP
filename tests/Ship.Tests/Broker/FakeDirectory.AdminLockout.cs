using Ship.Broker.Core;
using Ship.Broker.Core.AdminLockout;

namespace Ship.Tests.Broker;

// Two domain controllers with their own, non-replicated sign-in attributes per user, and their Security logs. The logs
// return every event they hold (newest first, up to the most asked for), as if the query matched them all, so the core's own
// check of which events are about the user is what decides. A DC can be made to fail, hang, refuse or lack the user.
internal sealed partial class FakeDirectory : ISignInActivityDirectory
{
    public static readonly DomainController Pdc = new("dc1.example.test", IsPdc: true, IsLocal: true);

    public static readonly DomainController OtherDc = new("dc2.example.test", IsPdc: false, IsLocal: false);

    public List<DomainController> DomainControllers { get; } = [Pdc, OtherDc];

    /// <summary>False: the configuration partition can't be read, so there are no DCs.</summary>
    public bool DomainControllersReadable { get; set; } = true;

    /// <summary>False: fSMORoleOwner can't be read, so no DC is known to be the PDC emulator.</summary>
    public bool PdcKnown { get; set; } = true;

    /// <summary>Attribute values (as text) per DC name and user.</summary>
    public Dictionary<(string Dc, Guid User), Dictionary<string, string>> SignInAttributes { get; } = [];

    /// <summary>DCs that throw when asked (as an unreachable one does).</summary>
    public HashSet<string> FailingDcs { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>DCs that never answer.</summary>
    public HashSet<string> HangingDcs { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Each sign-in read: "dc user attributes".</summary>
    public List<string> SignInReads { get; } = [];

    public SecurityLogAccess LogAccess { get; set; } = SecurityLogAccess.Allowed;

    /// <summary>Each DC's Security log.</summary>
    public Dictionary<string, List<SecurityEvent>> SecurityLogs { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>What reading these DCs' logs returns instead of their events (AccessDenied, Failed).</summary>
    public Dictionary<string, SecurityLogStatus> SecurityLogStatuses { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Logs that say they stopped at the time limit.</summary>
    public HashSet<string> SlowLogs { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Each Security log read, with what it was given.</summary>
    public List<(string Dc, string Admin, string Query, int MaxEvents, TimeSpan TimeLimit)> SecurityLogReads { get; } = [];

    /// <summary>Awaited before each Security log read, so a test can hold searches back.</summary>
    public Func<Task>? BeforeSecurityLogRead { get; set; }

    public void SetSignIn(DomainController dc, Guid user, DateTimeOffset? lastLogon = null, int? badPwdCount = null,
        DateTimeOffset? badPasswordTime = null, DateTimeOffset? lockoutTime = null, DateTimeOffset? lastLogonTimestamp = null)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Set(string name, DateTimeOffset? time)
        {
            if (time is { } value)
            {
                values[name] = value.UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
        }

        Set("lastLogon", lastLogon);
        Set("badPasswordTime", badPasswordTime);
        Set("lockoutTime", lockoutTime);
        Set("lastLogonTimestamp", lastLogonTimestamp);
        if (badPwdCount is { } count)
        {
            values["badPwdCount"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        SignInAttributes[(dc.Name, user)] = values;
    }

    public void AddSecurityEvent(DomainController dc, int id, DateTimeOffset time, params (string Name, string Value)[] data)
    {
        if (!SecurityLogs.TryGetValue(dc.Name, out var log))
        {
            SecurityLogs[dc.Name] = log = [];
        }

        log.Add(new SecurityEvent(id, time, data.ToDictionary(item => item.Name, item => item.Value, StringComparer.Ordinal)));
    }

    public Task<DomainControllerList?> ListDomainControllersAsync(CancellationToken cancellationToken) =>
        Task.FromResult(DomainControllersReadable
            ? new DomainControllerList([.. DomainControllers.Select(dc => PdcKnown ? dc : dc with { IsPdc = false })], PdcKnown)
            : null);

    public Task<IReadOnlyDictionary<string, string>?> ReadSignInAttributesAsync(
        DomainController domainController, Guid user, IReadOnlyList<string> attributes, CancellationToken cancellationToken)
    {
        lock (SignInReads)
        {
            SignInReads.Add($"{domainController.Name} {user:D} {string.Join(",", attributes)}");
        }

        if (HangingDcs.Contains(domainController.Name))
        {
            return new TaskCompletionSource<IReadOnlyDictionary<string, string>?>().Task;
        }

        if (FailingDcs.Contains(domainController.Name))
        {
            throw new InvalidOperationException("The LDAP server is unavailable.");
        }

        if (!_adminUsers.Any(details => details.Summary.Id == user))
        {
            return Task.FromResult<IReadOnlyDictionary<string, string>?>(null);
        }

        IReadOnlyDictionary<string, string> values = SignInAttributes.TryGetValue((domainController.Name, user), out var known)
            ? known.Where(item => attributes.Contains(item.Key, StringComparer.OrdinalIgnoreCase)).ToDictionary(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>();
        return Task.FromResult<IReadOnlyDictionary<string, string>?>(values);
    }

    public Task<SecurityLogAccess> SecurityLogAccessAsync(DirectoryAccount admin, CancellationToken cancellationToken) => Task.FromResult(LogAccess);

    public async Task<SecurityLogRead> ReadSecurityLogAsync(
        DirectoryAccount admin, DomainController domainController, string query, int maxEvents, TimeSpan timeLimit, CancellationToken cancellationToken)
    {
        lock (SecurityLogReads)
        {
            SecurityLogReads.Add((domainController.Name, admin.SamAccountName, query, maxEvents, timeLimit));
        }

        if (BeforeSecurityLogRead is { } wait)
        {
            await wait();
        }

        if (HangingDcs.Contains(domainController.Name))
        {
            await new TaskCompletionSource().Task.WaitAsync(cancellationToken);
        }

        if (FailingDcs.Contains(domainController.Name))
        {
            throw new InvalidOperationException("The RPC server is unavailable.");
        }

        if (SecurityLogStatuses.TryGetValue(domainController.Name, out var status))
        {
            return new SecurityLogRead(status, [], false, "refused");
        }

        var log = SecurityLogs.TryGetValue(domainController.Name, out var events) ? events.OrderByDescending(item => item.Time).ToList() : [];
        return new SecurityLogRead(SecurityLogStatus.Read, [.. log.Take(maxEvents)], log.Count > maxEvents || SlowLogs.Contains(domainController.Name));
    }
}
