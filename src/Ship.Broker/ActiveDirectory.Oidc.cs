using System.DirectoryServices.Protocols;
using Ship.Broker.Core;

namespace Ship.Broker;

internal sealed partial class ActiveDirectory
{
    public Task<DirectoryAccount?> FindByObjectGuidAsync(Guid id, CancellationToken cancellationToken) =>
        Task.Run(() => id == Guid.Empty ? null : AsBroker(connection =>
        {
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(id), UsersFilter, SearchScope.Base, AccountAttributes));
                return response.Entries.Count == 1 ? ToAccount(response.Entries[0]) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return null;
            }
        }), cancellationToken);
}
