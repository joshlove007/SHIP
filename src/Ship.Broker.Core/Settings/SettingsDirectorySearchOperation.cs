using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.SearchDirectory"/>: the pickers for OUs, groups and attributes, run as the admin.</summary>
public sealed class SettingsDirectorySearchOperation(AdminGate gate, ISettingsDirectory directory) : IBrokerOperation
{
    public const int MaxResults = 50;

    public string Name => SettingsOperations.SearchDirectory;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsDirectorySearchRequest>(request, out var input) || !Enum.IsDefined(input.Kind) ||
            input.Query is { Length: > SettingsDirectorySearchRequest.MaxQueryLength } || input.Query?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var text = input.Query?.Trim() ?? string.Empty;
        var found = await directory.SearchAsync(
            admin.Account, new SettingsDirectorySearch(input.Kind, text, SettingsDirectoryText.Filter(input.Kind, text), MaxResults), cancellationToken);
        return BrokerResponse.Ok(request.Id, new SettingsDirectorySearchResult([.. found.Take(MaxResults)], found.Count > MaxResults));
    }
}
