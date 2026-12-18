using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core;

public sealed class BrokerOperationOptions
{
    /// <summary>
    /// Every failed sign-in takes at least this long, so an unknown username (no password check needed) can't be told
    /// apart from a wrong password by timing. Windows itself delays a failed logon by about 2 to 3 seconds (measured on a
    /// Server 2025 DC), so the floor has to sit above that.
    /// </summary>
    public TimeSpan MinimumFailureDuration { get; set; } = TimeSpan.FromSeconds(3.5);
}

/// <summary>
/// Everything the broker does for the portal. Each operation checks the requester's proof itself; nothing the portal
/// says about who the user is gets trusted on its own.
/// </summary>
public sealed partial class BrokerOperationHandler(
    IAccountDirectory directory,
    SessionTicketService tickets,
    SignInThrottle throttle,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    ILogger<BrokerOperationHandler> logger) : IBrokerRequestHandler
{
    private const string InvalidCredentialsMessage = "The username or password is incorrect, or this account can't sign in here.";
    private const string InvalidSessionMessage = "Your session has ended. Sign in again.";
    private const int MaxPasswordLength = 512;

    // Windows' password APIs take NUL-terminated strings, so "Good-1!\0rest" would quietly become "Good-1!".
    private static bool IsUsablePassword(string? password) =>
        !string.IsNullOrEmpty(password) && password.Length <= MaxPasswordLength && !password.Contains('\0', StringComparison.Ordinal);

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Operation switch
        {
            BrokerOperations.Ping => Task.FromResult(BrokerResponse.Ok(request.Id, new PingResult(timeProvider.GetUtcNow()))),
            BrokerOperations.SignInWithPassword => SignInWithPasswordAsync(request, cancellationToken),
            BrokerOperations.GetMyProfile => GetMyProfileAsync(request, cancellationToken),
            BrokerOperations.GetPasswordPolicy => GetPasswordPolicyAsync(request, cancellationToken),
            BrokerOperations.ChangePassword => ChangePasswordAsync(request, cancellationToken),
            _ => Task.FromResult(BrokerResponse.Fail(request.Id, BrokerErrorCodes.UnknownOperation, $"This broker doesn't support '{request.Operation}'. Update the broker.")),
        };
    }

    private async Task<BrokerResponse> SignInWithPasswordAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!TryRead<PasswordSignInRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !IsUsablePassword(input.Password) ||
            !IsPortalSessionId(input.PortalSessionId))
        {
            return InvalidRequest(request);
        }

        var started = timeProvider.GetTimestamp();
        var account = await directory.FindByLoginAsync(login, cancellationToken);
        // Only real accounts can be guessed at, so only they get a counter; unknown names can't fill the table.
        if (account is not null && !throttle.TryReserveAttempt(account.Sid))
        {
            // Same answer as a wrong password: a distinct "throttled" reply would reveal that the account exists.
            LogThrottled(logger, login);
            return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }

        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            LogSignInRefused(logger, login, account is null ? "no such user" : "account may not sign in through SHIP");
            return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }

        var throttleKey = account.Sid;

        switch (await directory.CheckPasswordAsync(account, input.Password, cancellationToken))
        {
            case PasswordCheck.Valid:
                throttle.Reset(throttleKey);
                var (ticket, expiresAt) = tickets.Issue(account, input.PortalSessionId, "password");
                LogSignedIn(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new SignInResult(ticket, expiresAt, account.ToSummary()));

            case PasswordCheck.ChangeRequired:
                throttle.Reset(throttleKey);
                LogSignInRefused(logger, account.SamAccountName, "password must be changed");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordChangeRequired, "Your password has expired and must be changed.");

            default:
                LogSignInRefused(logger, account.SamAccountName, "wrong password or account unavailable");
                return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }
    }

    private async Task<BrokerResponse> GetMyProfileAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!TryRead<SessionRequest>(request, out var input))
        {
            return InvalidRequest(request);
        }

        var account = await ResolveSessionAsync(input, cancellationToken);
        if (account is null)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidSession, InvalidSessionMessage);
        }

        return BrokerResponse.Ok(request.Id, await directory.ReadProfileAsUserAsync(account, cancellationToken));
    }

    private async Task<BrokerResponse> GetPasswordPolicyAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerResponse.Ok(request.Id, await directory.GetPasswordPolicyAsync(cancellationToken));

    /// <summary>
    /// Changing a password needs the current one, so it is treated like a sign-in attempt: same throttle, same generic
    /// answer and timing floor for a wrong current password, unknown or disallowed account.
    /// </summary>
    private async Task<BrokerResponse> ChangePasswordAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!TryRead<PasswordChangeRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !IsUsablePassword(input.CurrentPassword) || !IsUsablePassword(input.NewPassword))
        {
            return InvalidRequest(request);
        }

        var started = timeProvider.GetTimestamp();
        var account = await directory.FindByLoginAsync(login, cancellationToken);
        if (account is not null && !throttle.TryReserveAttempt(account.Sid))
        {
            LogThrottled(logger, login);
            return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }

        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            LogPasswordChangeRefused(logger, login, account is null ? "no such user" : "account may not use SHIP");
            return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }

        switch (await directory.ChangePasswordAsync(account, input.CurrentPassword, input.NewPassword, cancellationToken))
        {
            case PasswordChangeOutcome.Changed:
                throttle.Reset(account.Sid);
                LogPasswordChanged(logger, account.SamAccountName);
                return BrokerResponse.Ok(request.Id, new PasswordChangeResult(account.ToSummary()));

            case PasswordChangeOutcome.Rejected:
                throttle.Reset(account.Sid);
                LogPasswordChangeRefused(logger, account.SamAccountName, "new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, match a recent password, or your password may have been changed too recently.");

            case PasswordChangeOutcome.Denied:
                LogPasswordChangeRefused(logger, account.SamAccountName, "the directory doesn't allow this account to change its password");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account isn't allowed to change its own password. Ask an administrator.");

            default:
                LogPasswordChangeRefused(logger, account.SamAccountName, "wrong current password or account unavailable");
                return await FailAfterMinimumAsync(started, BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage), cancellationToken);
        }
    }

    /// <summary>The account behind a valid ticket, looked up again so a since-disabled account loses access at once.</summary>
    private async Task<DirectoryAccount?> ResolveSessionAsync(SessionRequest input, CancellationToken cancellationToken)
    {
        if (tickets.Validate(input.Ticket, input.PortalSessionId) is not { } session)
        {
            return null;
        }

        var account = await directory.FindBySidAsync(session.Sid, cancellationToken);
        return account is not null && AccountPolicy.CanSignIn(account) ? account : null;
    }

    private async Task<BrokerResponse> FailAfterMinimumAsync(long started, BrokerResponse response, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }

        return response;
    }

    private static bool IsPortalSessionId(string? value) => value is { Length: >= 16 and <= 128 };

    private static BrokerResponse InvalidRequest(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidRequest, "The request was incomplete or malformed.");

    private static bool TryRead<T>(BrokerRequest request, [NotNullWhen(true)] out T? value)
        where T : class
    {
        value = null;
        if (request.Payload is not { } payload)
        {
            return false;
        }

        try
        {
            value = payload.Deserialize<T>(ChannelProtocol.JsonOptions);
        }
        catch (JsonException)
        {
            return false;
        }

        return value is not null;
    }

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information, Message = "Sign-in succeeded for {Account}.")]
    private static partial void LogSignedIn(ILogger logger, string account);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "Sign-in refused for '{Login}': {Reason}.")]
    private static partial void LogSignInRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 1005, Level = LogLevel.Information, Message = "Password changed by {Account}.")]
    private static partial void LogPasswordChanged(ILogger logger, string account);

    [LoggerMessage(EventId = 1006, Level = LogLevel.Warning, Message = "Password change refused for '{Login}': {Reason}.")]
    private static partial void LogPasswordChangeRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 1003, Level = LogLevel.Warning, Message = "Sign-in throttled for '{Login}' after repeated attempts.")]
    private static partial void LogThrottled(ILogger logger, string login);
}
