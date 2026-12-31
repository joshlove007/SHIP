using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary>
/// The recovery email and mobile number say where the owner is reached, so changing them needs a recent sign-in
/// (<see cref="ProfilePolicy.SaveMaxSignInAge"/>), like security questions, authenticator apps and push channels.
/// </summary>
internal static partial class ProfileRecovery
{
    public static bool Covers(string attribute) =>
        attribute is ProfileAttributes.RecoveryEmail or ProfileAttributes.Mobile;

    /// <summary>The refusal for a session that signed in too long ago; null when it may go on.</summary>
    public static BrokerResponse? RefuseStale(BrokerRequest request, ResolvedSession session, ProfilePolicy policy, TimeProvider timeProvider, ILogger logger)
    {
        if (session.Ticket.IsRecentSignIn(ConfirmGroup.AccountSecurity, policy.SaveMaxSignInAge, timeProvider.GetUtcNow()))
        {
            return null;
        }

        LogStale(logger, session.Account.SamAccountName);
        return BrokerResponse.Fail(request.Id, ProfileErrorCodes.ReauthenticationRequired,
            "For your security, sign in again before changing your recovery email or mobile number.");
    }

    [LoggerMessage(EventId = 5007, Level = LogLevel.Warning, Message = "Changing recovery details refused for {Account}: they signed in too long ago (Profile:SaveMaxSignInAge).")]
    private static partial void LogStale(ILogger logger, string account);
}
