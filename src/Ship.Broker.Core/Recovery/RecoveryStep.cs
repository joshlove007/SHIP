namespace Ship.Broker.Core.Recovery;

/// <summary>What an account has to do next to finish recovery (<see cref="RecoveryProfile.Next"/>).</summary>
public enum RecoveryStep
{
    /// <summary>Everything the profile asks for is proven; the password may be reset.</summary>
    Done,

    /// <summary>Enter the code emailed to the recovery address.</summary>
    Code,

    /// <summary>Answer security questions.</summary>
    Questions,

    /// <summary>Enter a code from the authenticator app (or a recovery code).</summary>
    Authenticator,

    /// <summary>The profile asks for a method this account can't use (no recovery email, no answers or authenticator set up).</summary>
    Impossible,
}
