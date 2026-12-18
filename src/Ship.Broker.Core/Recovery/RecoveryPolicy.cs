namespace Ship.Broker.Core.Recovery;

/// <summary>The "Recovery" section of the broker's policy.json.</summary>
public sealed class RecoveryPolicy
{
    public const string SectionName = "Recovery";

    /// <summary>Off until an admin turns it on.</summary>
    public bool Enabled { get; set; }

    /// <summary>Distinguished names of the OUs whose users may reset a forgotten password (sub-OUs included). Empty means the whole domain.</summary>
    public IList<string> AllowedOus { get; } = [];

    public bool UnlockOnReset { get; set; } = true;

    /// <summary>Emails the recovery address after a reset, so the owner notices a reset they didn't make.</summary>
    public bool NotifyOnReset { get; set; } = true;
}
