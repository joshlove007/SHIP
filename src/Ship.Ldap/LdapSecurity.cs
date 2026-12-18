namespace Ship.Ldap;

/// <summary>How the connection is encrypted. There is deliberately no plain option.</summary>
public enum LdapSecurity
{
    /// <summary>TLS from the first byte, usually on port 636.</summary>
    Ldaps,

    /// <summary>A plain connection upgraded with StartTLS before anything else is sent, usually on port 389.</summary>
    StartTls,
}
