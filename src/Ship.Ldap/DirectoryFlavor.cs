namespace Ship.Ldap;

/// <summary>Which kind of directory SHIP talks to in direct LDAP mode. Each has its own schema and password handling.</summary>
public enum DirectoryFlavor
{
    /// <summary>Microsoft Active Directory: sAMAccountName, objectSid, userAccountControl, passwords through unicodePwd.</summary>
    ActiveDirectory,

    /// <summary>A Samba Active Directory domain controller, which speaks Active Directory's schema.</summary>
    Samba,

    /// <summary>OpenLDAP with inetOrgPerson users, passwords through the Password Modify operation and ppolicy when it's loaded.</summary>
    OpenLdap,
}
