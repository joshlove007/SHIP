namespace Ship.Broker.Core.Helpdesk;

/// <summary>What <see cref="HelpdeskGate.CheckAsync"/> found out about a session.</summary>
public enum HelpdeskAccess
{
    InvalidSession,
    Disabled,

    /// <summary>Direct LDAP mode, and the policy doesn't allow the helpdesk there.</summary>
    DirectLdapRefused,
    NotHelpdesk,
    Helpdesk,
}
