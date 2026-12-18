namespace Ship.Broker.Core;

/// <summary>Whose rights a directory write uses.</summary>
public enum WriteAs
{
    /// <summary>The signed-in user, through S4U impersonation, so AD's own permissions apply.</summary>
    User,

    /// <summary>The broker's own identity. Only for attributes in the policy's broker-writable allow-list.</summary>
    Broker,
}

public enum DirectoryWriteOutcome
{
    Written,

    /// <summary>AD answered insufficientAccessRights. Nothing was written.</summary>
    InsufficientRights,

    /// <summary>AD refused the values themselves (a constraint or size limit). Nothing was written.</summary>
    Refused,
}

/// <summary>New value for one attribute. Both values null means clear it.</summary>
public sealed record AttributeChange(string Attribute, string? Text = null, byte[]? Binary = null)
{
    public bool Clears => Text is null && Binary is null;

    // Values are personal data (and photos are large); log lines get the attribute name only.
    public override string ToString() => Attribute;
}

/// <summary>Writes to a signed-in user's own directory entry. On a domain controller this is Active Directory.</summary>
public interface IProfileEditingDirectory
{
    /// <summary>
    /// Replaces the given attributes on <paramref name="account"/>'s own object, in one modify so either all of them are
    /// written or none. The caller decides what may be written; this only performs it with the chosen rights.
    /// </summary>
    Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken);
}
