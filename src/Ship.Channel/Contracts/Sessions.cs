namespace Ship.Channel;

/// <summary>
/// Signed-in sessions. The portal keeps the list of a user's sessions itself; the broker issues and checks the "Wasn't me"
/// links that security emails carry, so a link can only come from the broker and only works once.
/// </summary>
public static class SessionOperations
{
    /// <summary>
    /// <see cref="SecureAccountRequest"/> → <see cref="SecureAccountResult"/>. Anonymous: the link is the proof. Uses the link
    /// up; the portal then signs out every session of the account it names.
    /// </summary>
    public const string SecureAccount = "sessions.secureAccount";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to sessions.</summary>
public static class SessionErrorCodes
{
    /// <summary>
    /// The "Wasn't me" link can't be used: damaged, expired, already used, or the feature is off. Always the same answer,
    /// so the link reveals nothing.
    /// </summary>
    public const string InvalidLink = "secure_link_invalid";
}

/// <summary>Payload of <see cref="SessionOperations.SecureAccount"/>: the token from the link.</summary>
public sealed record SecureAccountRequest(string Token)
{
    /// <summary>The longest token the broker reads; the ones it issues are much shorter.</summary>
    public const int MaxTokenLength = 1024;

    public override string ToString() => nameof(SecureAccountRequest);
}

/// <summary>The account a used "Wasn't me" link was sent to.</summary>
public sealed record SecureAccountResult(string Sid, string SamAccountName);
