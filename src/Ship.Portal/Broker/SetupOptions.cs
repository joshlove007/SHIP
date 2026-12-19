namespace Ship.Portal.Broker;

/// <summary>The <c>Ship:Setup</c> settings.</summary>
internal sealed class SetupOptions
{
    public const string SectionName = "Ship:Setup";

    public SetupCodeRequirement RequireCode { get; set; } = SetupCodeRequirement.Auto;
}