namespace Ship.Portal.Discovery;

/// <summary>What a domain controller tells anyone in its rootDSE: enough to tell it's one, and which domain.</summary>
internal sealed record RootDse(string? DnsHostName, string? DefaultNamingContext, bool IsDomainController)
{
    /// <summary>The domain's DNS name from its naming context: <c>DC=local,DC=example,DC=com</c> is <c>local.example.com</c>.</summary>
    public string? DomainName =>
        DefaultNamingContext?.Split(',', StringSplitOptions.TrimEntries)
            .Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(part => part[3..])
            .ToList() is { Count: > 0 } labels ? string.Join('.', labels).ToLowerInvariant() : null;
}
