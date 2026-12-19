using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLockout;

namespace Ship.Broker;

// A user's sign-ins on every DC and the lockout source finder. The DCs are found in the configuration partition and asked for
// the user's own non-replicated sign-in attributes with the broker's rights (the core only asks for a user the admin read).
// The Security log is read as the admin (S4U) on this DC, so its own permissions decide; another DC can't be read as the admin
// (an S4U logon can't sign in elsewhere), so the broker reads it once the admin's logon shows Event Log Readers or
// Administrators, which on DCs are the domain's built-in groups.
internal sealed partial class ActiveDirectory : ISignInActivityDirectory
{
    private const string EventLogReadersSid = "S-1-5-32-573";

    private static readonly TimeSpan DomainControllerTimeout = TimeSpan.FromSeconds(5);

    // Status codes are hex in the Security log (0x18, 0xC000006A); the rest are text or decimal.
    private static readonly string[] EventFields =
        ["TargetUserName", "TargetDomainName", "TargetSid", "TargetUserSid", "IpAddress", "Workstation", "WorkstationName", "Status", "SubStatus", "LogonType"];

    private static readonly HashSet<string> HexFields = new(StringComparer.Ordinal) { "Status", "SubStatus" };

    public Task<DomainControllerList?> ListDomainControllersAsync(CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            if (ReadBase(connection, null, "configurationNamingContext", "defaultNamingContext", "dnsHostName") is not { } root ||
                Text(root, "configurationNamingContext") is not { } configuration || Text(root, "defaultNamingContext") is not { } domain)
            {
                return null;
            }

            var local = Text(root, "dnsHostName");
            var pdc = ReadBase(connection, domain, "fSMORoleOwner") is { } head ? Text(head, "fSMORoleOwner") : null;
            // Only names that are also a DC's computer account in the domain (a server trust or RODC account), so a stray server
            // object in the configuration partition can't point the broker's own sign-in at another machine.
            var accounts = SearchPaged(connection, domain,
                    "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))", "dNSHostName")
                .Select(entry => Text(entry, "dNSHostName")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            var sites = $"CN=Sites,{configuration}";
            var servers = SearchPaged(connection, sites, "(objectClass=server)", "dNSHostName")
                .Where(entry => Text(entry, "dNSHostName") is not null)
                .ToDictionary(entry => entry.DistinguishedName, entry => Text(entry, "dNSHostName")!, StringComparer.OrdinalIgnoreCase);
            var found = new List<DomainController>();
            foreach (var settings in SearchPaged(connection, sites, "(|(objectCategory=nTDSDSA)(objectCategory=nTDSDSARO))", "msDS-hasDomainNCs", "hasMasterNCs"))
            {
                var holdsDomain = Texts(settings, "msDS-hasDomainNCs").Concat(Texts(settings, "hasMasterNCs"))
                    .Any(nc => string.Equals(nc, domain, StringComparison.OrdinalIgnoreCase));
                if (holdsDomain && AdminDirectoryText.ParentDn(settings.DistinguishedName) is { } server && servers.TryGetValue(server, out var name) && accounts.Contains(name))
                {
                    found.Add(new DomainController(name, string.Equals(settings.DistinguishedName, pdc, StringComparison.OrdinalIgnoreCase),
                        string.Equals(name, local, StringComparison.OrdinalIgnoreCase)));
                }
            }

            return new DomainControllerList(found, pdc is not null && found.Count(dc => dc.IsPdc) == 1);
        }), cancellationToken);

    public Task<IReadOnlyDictionary<string, string>?> ReadSignInAttributesAsync(
        DomainController domainController, Guid user, IReadOnlyList<string> attributes, CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyDictionary<string, string>?>(() =>
        {
            using var connection = OpenTo(domainController);
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, [.. attributes]));
                if (response.Entries.Count != 1)
                {
                    return null;
                }

                var entry = response.Entries[0];
                return attributes.Where(name => Text(entry, name) is not null).ToDictionary(name => name, name => Text(entry, name)!, StringComparer.OrdinalIgnoreCase);
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return null;
            }
        }, cancellationToken);

    public Task<SecurityLogAccess> SecurityLogAccessAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var identity = S4UIdentity(admin);
            // Only enabled groups count (WindowsIdentity.Groups leaves out deny-only ones).
            if (identity.Groups is not { } groups)
            {
                return SecurityLogAccess.Unknown;
            }

            return groups.OfType<SecurityIdentifier>().Any(sid => sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || sid.Value == EventLogReadersSid)
                ? SecurityLogAccess.Allowed
                : SecurityLogAccess.Denied;
        }, cancellationToken);

    public Task<SecurityLogRead> ReadSecurityLogAsync(
        DirectoryAccount admin, DomainController domainController, string query, int maxEvents, TimeSpan timeLimit, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (!domainController.IsLocal)
            {
                return ReadSecurityLog(domainController.Name, query, maxEvents, timeLimit, cancellationToken);
            }

            using var identity = S4UIdentity(admin);
            return WindowsIdentity.RunImpersonated(identity.AccessToken, () => ReadSecurityLog(null, query, maxEvents, timeLimit, cancellationToken));
        }, cancellationToken);

    /// <summary>
    /// The events of a structured query, newest first, in batches: at most <paramref name="maxEvents"/> (one more is read to tell
    /// whether there were more), stopping once <paramref name="timeLimit"/> is up. Null <paramref name="host"/>: this machine.
    /// </summary>
    private static SecurityLogRead ReadSecurityLog(string? host, string query, int maxEvents, TimeSpan timeLimit, CancellationToken cancellationToken)
    {
        var watch = Stopwatch.StartNew();
        var events = new List<SecurityEvent>();
        try
        {
            using var session = host is null ? null : new EventLogSession(host);
            var eventQuery = new EventLogQuery(null, PathType.LogName, query) { ReverseDirection = true };
            if (session is not null)
            {
                eventQuery.Session = session;
            }

            using var reader = new EventLogReader(eventQuery) { BatchSize = 100 };
            using var selector = new EventLogPropertySelector(EventFields.Select(name => $"Event/EventData/Data[@Name='{name}']"));
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var left = timeLimit - watch.Elapsed;
                if (left <= TimeSpan.Zero)
                {
                    return new SecurityLogRead(SecurityLogStatus.Read, events, true);
                }

                using var record = reader.ReadEvent(left);
                if (record is null)
                {
                    return new SecurityLogRead(SecurityLogStatus.Read, events, watch.Elapsed >= timeLimit);
                }

                if (events.Count >= maxEvents)
                {
                    return new SecurityLogRead(SecurityLogStatus.Read, events, true);
                }

                if (ToSecurityEvent(record, selector) is { } item)
                {
                    events.Add(item);
                }
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            return new SecurityLogRead(SecurityLogStatus.AccessDenied, [], false, ex.Message);
        }
        catch (EventLogException ex) when (watch.Elapsed >= timeLimit)
        {
            // Reading the next batch ran into the time limit: what was read so far is the answer.
            return new SecurityLogRead(SecurityLogStatus.Read, events, true, ex.Message);
        }
        catch (EventLogException ex)
        {
            return new SecurityLogRead(events.Count > 0 ? SecurityLogStatus.Read : SecurityLogStatus.Failed, events, events.Count > 0, ex.Message);
        }
    }

    private static SecurityEvent? ToSecurityEvent(EventRecord record, EventLogPropertySelector selector)
    {
        if (record.TimeCreated is not { } created || record is not EventLogRecord logRecord)
        {
            return null;
        }

        var values = logRecord.GetPropertyValues(selector);
        var data = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < EventFields.Length && i < values.Count; i++)
        {
            if (EventValue(EventFields[i], values[i]) is { } text)
            {
                data[EventFields[i]] = text;
            }
        }

        return new SecurityEvent(record.Id, new DateTimeOffset(created.ToUniversalTime(), TimeSpan.Zero), data);
    }

    private static string? EventValue(string name, object? value) => value switch
    {
        null => null,
        string text => text,
        SecurityIdentifier sid => sid.Value,
        uint number when HexFields.Contains(name) => string.Create(CultureInfo.InvariantCulture, $"0x{number:X}"),
        int number when HexFields.Contains(name) => string.Create(CultureInfo.InvariantCulture, $"0x{number:X}"),
        IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString(),
    };

    /// <summary>Entries under <paramref name="baseDn"/>, in pages (at most a few thousand).</summary>
    private static List<SearchResultEntry> SearchPaged(LdapConnection connection, string baseDn, string filter, params string[] attributes)
    {
        var request = new SearchRequest(baseDn, filter, SearchScope.Subtree, attributes);
        var paging = new PageResultRequestControl(500);
        request.Controls.Add(paging);
        var found = new List<SearchResultEntry>();
        while (true)
        {
            var response = (SearchResponse)connection.SendRequest(request);
            found.AddRange(response.Entries.Cast<SearchResultEntry>());
            if (response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie || found.Count > 5000)
            {
                return found;
            }

            paging.Cookie = cookie;
        }
    }

    /// <summary>LDAP to a DC of this domain with the broker's rights, signed and sealed, giving up after a few seconds.</summary>
    private static LdapConnection OpenTo(DomainController domainController)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(domainController.IsLocal ? "localhost" : domainController.Name, 389, fullyQualifiedDnsHostName: true, connectionless: false))
        {
            AuthType = AuthType.Negotiate,
            Timeout = DomainControllerTimeout,
        };
        try
        {
            connection.SessionOptions.ProtocolVersion = 3;
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
            connection.Bind();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
