using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary>
/// <see cref="BrokerOperations.SignInWithPassword"/>: checks the password and issues a session ticket, or (when the account
/// uses an authenticator app) a challenge for the code (<see cref="SignInSecondStep"/>).
/// </summary>
public sealed partial class PasswordSignInOperation(
    CredentialGate gate, IAccountDirectory directory, SignInSecondStep secondStep, TimeProvider timeProvider, ILogger<PasswordSignInOperation> logger) : IBrokerOperation
{
    public string Name => BrokerOperations.SignInWithPassword;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordSignInRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPassword(input.Password) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            !BrokerRequests.IsValidEnrolled(input.Enrolled))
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
                var (response, signedIn) = await secondStep.FinishAsync(
                    request, account, input.PortalSessionId, "password", timeProvider.GetUtcNow(), provenMfa: false, input.Enrolled, cancellationToken);
                if (signedIn)
                {
                    LogSignedIn(logger, account.SamAccountName);
                }

                return response;

            case PasswordCheckOutcome.ChangeRequired:
                gate.Succeeded(account);
                LogSignInRefused(logger, account.SamAccountName, "password must be changed");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordChangeRequired, "Your password has expired and must be changed.");

            case PasswordCheckOutcome.ExpiredNoChange:
                // The password was right, so it doesn't count against the account; but there's no session, and no change page.
                gate.Succeeded(account);
                LogSignInRefused(logger, account.SamAccountName, "password expired with no grace logins left, so it can't be changed with it");
                return PasswordExpiredNoChange(request);

            default:
                LogSignInRefused(logger, account.SamAccountName, "wrong password or account unavailable");
                return await gate.FailAsync(request, entry, cancellationToken);
        }
    }

    internal static BrokerResponse PasswordExpiredNoChange(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordExpiredNoChange,
            "Your password has expired and can't be used to change it any more. Reset it with \"Forgot password\", or ask an administrator.");

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information, Message = "Sign-in succeeded for {Account}.")]
    private static partial void LogSignedIn(ILogger logger, string account);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "Sign-in refused for '{Login}': {Reason}.")]
    private static partial void LogSignInRefused(ILogger logger, string login, string reason);
}
