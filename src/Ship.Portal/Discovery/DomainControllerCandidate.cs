namespace Ship.Portal.Discovery;

/// <summary>A domain controller setup found, to fill in "Install it for me" or direct LDAP with one click.</summary>
/// <param name="HostName">Its DNS name, as it reports it (dnsHostName) or as DNS names it.</param>
/// <param name="Domain">The domain's DNS name, for example <c>example.local</c>, when known.</param>
/// <param name="NamingContext">The domain's distinguished name (defaultNamingContext), when known.</param>
/// <param name="Source">How it was found: <c>DNS</c> or <c>Network scan</c>.</param>
public sealed record DomainControllerCandidate(string HostName, string? Domain, string? Address, string? NamingContext, string Source);