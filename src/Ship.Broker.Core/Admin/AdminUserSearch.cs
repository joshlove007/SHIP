namespace Ship.Broker.Core.Admin;

/// <summary>A user search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker, never by the portal.</summary>
public sealed record AdminUserSearch(string Text, string LdapFilter, int Page, int PageSize);
