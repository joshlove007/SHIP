using System.Collections.Concurrent;
using System.DirectoryServices.Protocols;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Ship.Broker.Core;

namespace Ship.Broker;

internal sealed partial class ActiveDirectory : IAppAccountDirectory
{
    // Listing many accounts asks for the same two DNs each time, so they're kept for a few seconds.
    private static readonly TimeSpan AppDnKept = TimeSpan.FromSeconds(10);
    private readonly ConcurrentDictionary<Guid, (string? Dn, long Until)> _appDns = new();

    public Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken) => Task.Run(() => DnOf(id), cancellationToken);

    public Task<Guid?> FindOuAsync(CancellationToken cancellationToken) =>
        Task.Run(() => GuidAt($"OU={AppAccounts.OuName},{_baseDn.Value}", "(objectClass=organizationalUnit)"), cancellationToken);

    public Task<Guid?> FindGroupAsync(Guid ou, CancellationToken cancellationToken) =>
        Task.Run(() => DnOf(ou) is { } dn ? GuidAt($"CN={AppAccounts.GroupName},{dn}", "(objectClass=group)") : null, cancellationToken);

    // By objectGUID, so a rename or move doesn't lose it.
    private string? DnOf(Guid id)
    {
        if (_appDns.TryGetValue(id, out var kept) && Environment.TickCount64 < kept.Until)
        {
            return kept.Dn;
        }

        var dn = ReadBase($"<GUID={id:D}>", "(objectClass=*)")?.DistinguishedName;
        // Only what was found: an object made a moment ago must show at once.
        if (dn is not null)
        {
            _appDns[id] = (dn, Environment.TickCount64 + (long)AppDnKept.TotalMilliseconds);
        }

        return dn;
    }

    private static Guid? GuidAt(string dn, string filter) =>
        ReadBase(dn, filter) is { } entry && Bytes(entry, "objectGUID") is { Length: 16 } guid ? new Guid(guid) : null;

    // The entry at that DN, or null when there's none; any other failure throws, so it never reads as "not there".
    // Always as the broker itself, even when the caller is acting as a user.
    private static SearchResultEntry? ReadBase(string dn, string filter) => WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () => AsBroker(connection =>
    {
        try
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(dn, filter, SearchScope.Base, "objectGUID"));
            return response.Entries.Count == 1 ? response.Entries[0] : null;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
        {
            return null;
        }
    }));
}
