using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.CheckAuthenticator"/>: checks a code from the caller's authenticator app. Recovery codes
/// aren't taken (they're for the user's own recovery). Each code works once, and wrong ones count against the account's
/// recovery budget, so the helpdesk can't be used to guess around it. An authenticator the account could have written
/// itself isn't trusted, as for recovery.
/// </summary>
public sealed class HelpdeskCheckAuthenticatorOperation(HelpdeskCallers callers, Authenticators authenticators, AuthenticatorThrottle throttle) : IBrokerOperation
{
    public string Name => HelpdeskOperations.CheckAuthenticator;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskCodeRequest>(request, out var input) || input.Code is not { Length: > 0 and <= 64 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        const HelpdeskVerificationMethod method = HelpdeskVerificationMethod.Authenticator;
        var (context, refusal) = await callers.EnterAsync(request, input.Session, input.Target, method, counts: true, cancellationToken);
        if (context is null)
        {
            return refusal!;
        }

        if (authenticators.PolicyOrNull is not { Enabled: true } policy)
        {
            return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable, "Authenticator apps aren't turned on.", "authenticator apps are off");
        }

        var account = context.Target.Account;
        AuthenticatorRecord? record = null;
        try
        {
            record = (await authenticators.ReadAsync(account, cancellationToken)).Record;
            if (record is null || await authenticators.UserCanChangeItAsync(account, "it isn't used to check helpdesk callers", cancellationToken))
            {
                record?.Wipe();
                return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable,
                    "They have no authenticator app SHIP can use to check them.", "no usable authenticator app");
            }
        }
#pragma warning disable CA1031 // A store that can't be read means the app can't be used to check the caller.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            record?.Wipe();
            return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable,
                "Their authenticator app can't be read right now. Check them another way.", "the authenticator couldn't be read: " + ex.GetType().Name);
        }

        var sid = account.Sid;
        if (!throttle.TryReserve(AuthenticatorUse.Recovery, sid, policy, out _))
        {
            record.Wipe();
            return callers.Failed(request, context, method, BrokerErrorCodes.Throttled,
                "Codes from their app are paused after too many wrong ones. Try again later, or check them another way.", "codes are paused after too many wrong ones");
        }

        AuthenticatorCheck check;
        try
        {
            check = await authenticators.CheckAsync(account, record, input.Code, allowRecoveryCodes: false, cancellationToken);
        }
        finally
        {
            record.Wipe();
        }

        if (check == AuthenticatorCheck.Code)
        {
            throttle.Reset(AuthenticatorUse.Recovery, sid);
            return await callers.PassedAsync(request, context, method, cancellationToken);
        }

        throttle.RecordFailure(AuthenticatorUse.Recovery, sid, policy);
        return callers.Failed(request, context, method, HelpdeskErrorCodes.WrongCode,
            "That code didn't work. Ask for the newest code their app shows.", check == AuthenticatorCheck.Replayed ? "the code was already used" : "wrong code");
    }
}
