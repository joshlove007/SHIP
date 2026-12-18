using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

public sealed class PingOperation(TimeProvider timeProvider) : IBrokerOperation
{
    public string Name => BrokerOperations.Ping;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(BrokerResponse.Ok(request.Id, new PingResult(timeProvider.GetUtcNow())));
}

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
            input.PortalSessionId is not { Length: >= 16 and <= 128 })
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
            case PasswordCheck.Valid:
                gate.Succeeded(account);
                var (ticket, expiresAt) = tickets.Issue(account, input.PortalSessionId, "password");
                LogSignedIn(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new SignInResult(ticket, expiresAt, account.ToSummary()));

            case PasswordCheck.ChangeRequired:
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

/// <summary><see cref="BrokerOperations.GetMyProfile"/>: the signed-in user's own entry, read as that user.</summary>
public sealed class MyProfileOperation(SessionResolver sessions, IAccountDirectory directory) : IBrokerOperation
{
    public string Name => BrokerOperations.GetMyProfile;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveAsync(input, cancellationToken) is { } account
            ? BrokerResponse.Ok(request.Id, await directory.ReadProfileAsUserAsync(account, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }
}

public sealed class PasswordPolicyOperation(IAccountDirectory directory) : IBrokerOperation
{
    public string Name => BrokerOperations.GetPasswordPolicy;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerResponse.Ok(request.Id, await directory.GetPasswordPolicyAsync(cancellationToken));
}

/// <summary>
/// <see cref="BrokerOperations.ChangePassword"/>. Needs the current password, so it goes through the same
/// <see cref="CredentialGate"/> as sign-in: same throttle, generic answer and timing floor.
/// </summary>
public sealed partial class ChangePasswordOperation(CredentialGate gate, IAccountDirectory directory, ILogger<ChangePasswordOperation> logger) : IBrokerOperation
{
    public string Name => BrokerOperations.ChangePassword;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordChangeRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPassword(input.CurrentPassword) ||
            !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var entry = await gate.EnterAsync(login, cancellationToken);
        if (entry.Account is not { } account)
        {
            LogPasswordChangeRefused(logger, login, entry.RefusalReason!);
            return await gate.FailAsync(request, entry, cancellationToken);
        }

        switch (await directory.ChangePasswordAsync(account, input.CurrentPassword, input.NewPassword, cancellationToken))
        {
            case PasswordChangeOutcome.Changed:
                gate.Succeeded(account);
                LogPasswordChanged(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new PasswordChangeResult(account.ToSummary()));

            case PasswordChangeOutcome.Rejected:
                gate.Succeeded(account);
                LogPasswordChangeRefused(logger, account.SamAccountName, "new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, match a recent password, or your password may have been changed too recently.");

            case PasswordChangeOutcome.Denied:
                LogPasswordChangeRefused(logger, account.SamAccountName, "the directory doesn't allow this account to change its password");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account isn't allowed to change its own password. Ask an administrator.");

            default:
                LogPasswordChangeRefused(logger, account.SamAccountName, "wrong current password or account unavailable");
                return await gate.FailAsync(request, entry, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 1005, Level = LogLevel.Information, Message = "Password changed by {Account}.")]
    private static partial void LogPasswordChanged(ILogger logger, string account);

    [LoggerMessage(EventId = 1006, Level = LogLevel.Warning, Message = "Password change refused for '{Login}': {Reason}.")]
    private static partial void LogPasswordChangeRefused(ILogger logger, string login, string reason);
}