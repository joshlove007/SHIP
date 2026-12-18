namespace Ship.Broker.Core.Entra;

/// <summary>What <see cref="EntraTokenValidator"/> found: the identity, or why the token was refused.</summary>
/// <param name="Problem">Why the token was refused, for the event log (never the token itself).</param>
/// <param name="KeysUnavailable">True when the token couldn't be checked because the tenant's keys couldn't be fetched.</param>
public sealed record EntraTokenCheck(EntraIdentity? Identity, string? Problem, bool KeysUnavailable = false)
{
    public static EntraTokenCheck Refused(string problem) => new(null, problem);
}
