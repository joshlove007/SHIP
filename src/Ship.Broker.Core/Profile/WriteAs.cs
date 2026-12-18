namespace Ship.Broker.Core.Profile;

/// <summary>Whose rights a directory write uses.</summary>
public enum WriteAs
{
    /// <summary>The signed-in user, through S4U impersonation, so AD's own permissions apply.</summary>
    User,

    /// <summary>The broker's own identity. Only for attributes in the policy's broker-writable allow-list.</summary>
    Broker,
}
