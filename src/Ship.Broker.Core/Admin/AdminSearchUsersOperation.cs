using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary><see cref="AdminOperations.SearchUsers"/>, run as the admin.</summary>
public sealed class AdminSearchUsersOperation(AdminGate gate, IAdminDirectory directory) : IBrokerOperation
{
    /// <summary>The directory looks at no more than this many matches; a broader search has to be narrowed down.</summary>
    public const int MaxScannedResults = 1000;

    public string Name => AdminOperations.SearchUsers;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserSearchRequest>(request, out var input) ||
            input.Query is { Length: > AdminUserSearchRequest.MaxQueryLength } ||
            input.Query?.Any(char.IsControl) == true ||
            input.Page < 0)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var pageSize = Math.Clamp(input.PageSize, 1, AdminUserSearchRequest.MaxPageSize);
        if ((long)(input.Page + 1) * pageSize > MaxScannedResults)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var text = input.Query?.Trim() ?? string.Empty;
        var result = await directory.SearchUsersAsync(
            admin.Account, new AdminUserSearch(text, AdminDirectoryText.UserSearchFilter(text), input.Page, pageSize), cancellationToken);
        return BrokerResponse.Ok(request.Id, result with
        {
            Users = [.. result.Users.Take(pageSize)],
            Page = input.Page,
            PageSize = pageSize,
            HasMore = (result.HasMore || result.Users.Count > pageSize) && (long)(input.Page + 2) * pageSize <= MaxScannedResults,
        });
    }
}
