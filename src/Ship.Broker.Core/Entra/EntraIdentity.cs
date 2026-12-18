namespace Ship.Broker.Core.Entra;

/// <summary>Who an ID token that passed every check says signed in.</summary>
/// <param name="ObjectId">The Entra object id (<c>oid</c>), for the event log.</param>
/// <param name="OnPremisesSid">The synced AD objectSid (<c>onprem_sid</c>), when the app registration asks for it and the user is synced.</param>
/// <param name="UserPrincipalName">The <c>upn</c> claim, else <c>preferred_username</c>.</param>
/// <param name="AuthenticatedAt">When the user last entered credentials at Microsoft (<c>auth_time</c>), when the token says.</param>
/// <param name="AuthenticationMethods">The <c>amr</c> values, for example <c>pwd</c> and <c>mfa</c>.</param>
public sealed record EntraIdentity(
    string? ObjectId,
    string? OnPremisesSid,
    string? UserPrincipalName,
    DateTimeOffset? AuthenticatedAt,
    IReadOnlyList<string> AuthenticationMethods)
{
    /// <summary>How to name this person in the event log before an AD account is known.</summary>
    public string Label => UserPrincipalName ?? ObjectId ?? "(unnamed Entra account)";
}
