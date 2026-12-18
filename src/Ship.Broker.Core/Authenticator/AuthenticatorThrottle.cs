using Ship.Broker.Core.Questions;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Wrong authenticator codes per account: after <see cref="AuthenticatorPolicy.MaxWrongCodes"/> wrong ones, codes are
/// refused for <see cref="AuthenticatorPolicy.LockoutDuration"/>, right or wrong. Sign-in and password recovery count
/// separately, so strangers trying codes on the forgot-password page can't lock the owner out of signing in.
/// </summary>
/// <remarks>A try is reserved before the code is checked and only given back when it was right, so parallel requests can't share the budget.</remarks>
public sealed class AuthenticatorThrottle(TimeProvider timeProvider)
{
    private readonly QuestionsThrottle _signIn = new(timeProvider);
    private readonly QuestionsThrottle _recovery = new(timeProvider);

    public bool TryReserve(AuthenticatorUse use, string sid, AuthenticatorPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return For(use).TryReserve(sid, policy.MaxWrongCodes, policy.LockoutDuration);
    }

    /// <summary>The reserved try was wrong. True when it used up the budget and started a pause.</summary>
    public bool RecordFailure(AuthenticatorUse use, string sid, AuthenticatorPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return For(use).RecordFailure(sid, policy.MaxWrongCodes, policy.LockoutDuration);
    }

    public void Reset(AuthenticatorUse use, string sid) => For(use).Reset(sid);

    private QuestionsThrottle For(AuthenticatorUse use) => use == AuthenticatorUse.Recovery ? _recovery : _signIn;
}
