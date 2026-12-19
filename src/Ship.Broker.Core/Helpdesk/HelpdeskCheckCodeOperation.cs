using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.CheckCode"/>: checks the code the caller read back. It only works for the helpdesk user who
/// sent it, once, and a few wrong tries drop it.
/// </summary>
public sealed class HelpdeskCheckCodeOperation(HelpdeskCallers callers, OneTimeCodeService codes) : IBrokerOperation
{
    public string Name => HelpdeskOperations.CheckCode;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskCodeRequest>(request, out var input) || input.Code is not { Length: > 0 and <= 32 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        const HelpdeskVerificationMethod method = HelpdeskVerificationMethod.EmailCode;
        var (context, refusal) = await callers.EnterAsync(request, input.Session, input.Target, method, counts: true, cancellationToken);
        if (context is null)
        {
            return refusal!;
        }

        var key = HelpdeskSendCodeOperation.CodeKey(context.Target.Sid, context.Helpdesk.Account.Sid);
        return codes.Verify(HelpdeskSendCodeOperation.CodePurpose, key, input.Code) == CodeCheckOutcome.Accepted
            ? await callers.PassedAsync(request, context, method, cancellationToken)
            : callers.Failed(request, context, method, HelpdeskErrorCodes.WrongCode,
                "That code didn't work. Check it with the caller, or send a new one.", "wrong, expired or used-up code");
    }
}
