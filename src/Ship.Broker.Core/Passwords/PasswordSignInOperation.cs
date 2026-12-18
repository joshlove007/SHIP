using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary><see cref="BrokerOperations.SignInWithPassword"/>: checks the password and issues a session ticket.</summary>
public sealed partial class PasswordSignInOperation(
    CredentialGate gate, IAccountDirectory directory, SessionTicketService tickets, ILogger<PasswordSignInOperation> logger) : IBrokerOperation
{
    public string Name => BrokerOperations.SignInWithPassword;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSignInRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPassword(input.Password) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var entry = await gate.EnterAsync(login, cancellationToken);
        if (entry.Account is not { } account)
        {
            LogSignInRefused(logger, login, entry.RefusalReason!);
            return await gate.FailAsync(request, entry, cancellationToken);
        }

        switch (await directory.CheckPasswordAsync(account, input.Password, cancellationToken))
        {
            case PasswordCheckOutcome.Valid:
                gate.Succeeded(account);
                var (ticket, expiresAt) = tickets.Issue(account, input.PortalSessionId, "password");
                LogSignedIn(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new SignInResult(ticket, expiresAt, account.ToSummary()));

            case PasswordCheckOutcome.ChangeRequired:
                gate.Succeeded(account);
                LogSignInRefused(logger, account.SamAccountName, "password must be changed");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordChangeRequired, "Your password has expired and must be changed.");

            default:
                LogSignInRefused(logger, account.SamAccountName, "wrong password or account unavailable");
                return await gate.FailAsync(request, entry, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information, Message = "Sign-in succeeded for {Account}.")]
    private static partial void LogSignedIn(ILogger logger, string account);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "Sign-in refused for '{Login}': {Reason}.")]
    private static partial void LogSignInRefused(ILogger logger, string login, string reason);
}
