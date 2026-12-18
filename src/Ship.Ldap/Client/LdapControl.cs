namespace Ship.Ldap.Client;

/// <summary>A request control, such as Active Directory's password policy hints.</summary>
internal sealed record LdapControl(string Oid, bool IsCritical, byte[]? Value);
