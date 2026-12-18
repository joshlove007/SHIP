namespace Ship.Broker.Core.Questions;

/// <summary>Where the answer pepper lives, for Settings: kept across restarts or not, and when it was created (null if not yet).</summary>
/// <param name="Location">Where it's kept, as Settings says it: "on this domain controller", or the portal's key folder in direct LDAP mode.</param>
public sealed record AnswerPepperStatus(bool Persistent, DateTimeOffset? CreatedAt, string Location = AnswerPepperStatus.OnThisDomainController)
{
    public const string OnThisDomainController = "on this domain controller";

    public const string InThePortalsKeyFolder = "in the portal's key folder (/config/keys)";
}