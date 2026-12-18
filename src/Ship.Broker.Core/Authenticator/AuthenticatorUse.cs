namespace Ship.Broker.Core.Authenticator;

/// <summary>What an authenticator code is being used for; each has its own budget of wrong codes.</summary>
public enum AuthenticatorUse
{
    SignIn,
    Recovery,
}
