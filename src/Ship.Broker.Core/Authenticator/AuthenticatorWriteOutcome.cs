namespace Ship.Broker.Core.Authenticator;

/// <summary>What happened when <see cref="IAuthenticatorStore.WriteAsync"/> stored an authenticator.</summary>
public enum AuthenticatorWriteOutcome
{
    Written,

    /// <summary>The directory said the caller may not write the attribute. Nothing was written.</summary>
    Denied,

    /// <summary>The store refused the value (for example the attribute doesn't exist in the schema). Nothing was written.</summary>
    Failed,
}
