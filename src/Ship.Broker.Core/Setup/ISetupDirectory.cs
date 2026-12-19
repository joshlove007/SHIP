namespace Ship.Broker.Core.Setup;

/// <summary>The directory side of finishing setup: who may choose the first admin group.</summary>
public interface ISetupDirectory
{
    /// <summary>
    /// Reads <paramref name="account"/>'s own token on the DC (S4U, with every group the DC computes, nested ones included):
    /// whether it holds BUILTIN\Administrators (S-1-5-32-544) enabled, and, when <paramref name="group"/> (sAMAccountName or
    /// DN) is given, that group. Throws when the directory can't be asked.
    /// </summary>
    Task<SetupCallerCheck> CheckCallerAsync(DirectoryAccount account, string? group, CancellationToken cancellationToken);

    /// <summary>
    /// The sAMAccountName of the Domain Admins group (RID 512) of <paramref name="account"/>'s domain, which has another name
    /// on non-English domains, to suggest as the first admin group. Null when there's none or this directory can't tell.
    /// Throws when the directory can't be asked.
    /// </summary>
    Task<string?> DomainAdminsGroupAsync(DirectoryAccount account, CancellationToken cancellationToken);
}
