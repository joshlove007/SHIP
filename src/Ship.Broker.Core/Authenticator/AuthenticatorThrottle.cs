using Ship.Broker.Core.Questions;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Wrong authenticator codes per account: after <see cref="AuthenticatorPolicy.MaxWrongCodes"/> wrong ones, codes are
/// refused for <see cref="AuthenticatorPolicy.LockoutDuration"/>, right or wrong. Sign-in and password recovery count
/// separately, so strangers trying codes on the forgot-password page can't lock the owner out of signing in.
/// </summary>
/// <remarks>
/// A try is reserved before the code is checked, so parallel requests can't share the budget. A right code resets the count;
/// a try that was never decided (a right recovery code that couldn't be marked used) is given back with
/// <see cref="Release"/>, into the window it came from only, like <see cref="QuestionsThrottle"/>.
/// </remarks>
public sealed class AuthenticatorThrottle(TimeProvider timeProvider)
{
    private readonly QuestionsThrottle _signIn = new(timeProvider);
    private readonly QuestionsThrottle _recovery = new(timeProvider);

    /// <param name="reservation">Names the window the try came from, for <see cref="Release"/>.</param>
    public bool TryReserve(AuthenticatorUse use, string sid, AuthenticatorPolicy policy, out long reservation)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return For(use).TryReserve(sid, policy.MaxWrongCodes, policy.LockoutDuration, out reservation);
    }

    /// <summary>Gives back a reserved try that wasn't decided either way, so it doesn't count as wrong.</summary>
    public void Release(AuthenticatorUse use, string sid, long reservation) => For(use).Release(sid, reservation);

    /// <summary>The reserved try was wrong. True when it used up the budget and started a pause.</summary>
    public bool RecordFailure(AuthenticatorUse use, string sid, AuthenticatorPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return For(use).RecordFailure(sid, policy.MaxWrongCodes, policy.LockoutDuration);
    }

    public void Reset(AuthenticatorUse use, string sid) => For(use).Reset(sid);

    private QuestionsThrottle For(AuthenticatorUse use) => use == AuthenticatorUse.Recovery ? _recovery : _signIn;
}
