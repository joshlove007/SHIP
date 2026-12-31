using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Get"/>: the settings and their values, for admins only.</summary>
public sealed partial class SettingsGetOperation(AdminGate gate, SettingsService settings, ILogger<SettingsGetOperation> logger) : IBrokerOperation
{
    public string Name => SettingsOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsGetRequest>(request, out var input) || input.Section is { Length: > 100 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // Sections that decide who SHIP trusts always need a fresh sign-in, so their editors unlock by the strict time; the others
        // by the one the policy asks for.
        var until = SettingsService.AlwaysAsksFreshSignIn(input.Section)
            ? gate.RecentSignInUntil(admin.Ticket, ConfirmGroups.ForSection(input.Section))
            : gate.RecentSignInUntil(admin.Ticket);
        if (settings.Describe(input.Section, until) is not { } overview)
        {
            return BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section. Reload the page.");
        }

        if (input.Export)
        {
            LogExported(logger, admin.Account.SamAccountName);
        }

        return BrokerResponse.Ok(request.Id, overview);
    }

    [LoggerMessage(EventId = 8012, Level = LogLevel.Information, Message = "{Admin} downloaded SHIP's settings as a file.")]
    private static partial void LogExported(ILogger logger, string admin);
}
