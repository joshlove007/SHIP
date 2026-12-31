using System.Security.Cryptography;
using Novell.Directory.Ldap;

namespace Ship.Ldap.Client;

/// <summary>One bound Novell connection behind <see cref="ILdapSession"/>.</summary>
internal sealed class NovellLdapSession(LdapConnection connection, PasswordPolicyResponse? bindPolicy = null) : ILdapSession
{
    public PasswordPolicyResponse? BindPolicy => bindPolicy;

    private const int PageSize = 250;
    private const int TimeoutMilliseconds = 30_000;

    public async Task<IReadOnlyList<LdapEntry>> SearchAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken)
    {
        var found = new List<LdapEntry>();
        await SearchPagesAsync(baseDn, scope, filter, attributes, sizeLimit, entry =>
        {
            found.Add(entry);
            return sizeLimit <= 0 || found.Count < sizeLimit;
        }, cancellationToken);
        return found;
    }

    public async Task<IReadOnlyList<LdapEntry>> SearchExtendedAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken)
    {
        var found = new List<LdapEntry>();
        await SearchPagesAsync(baseDn, scope, filter, attributes, sizeLimit, entry =>
        {
            found.Add(entry);
            return sizeLimit <= 0 || found.Count < sizeLimit;
        }, cancellationToken, new Novell.Directory.Ldap.LdapControl(LdapAsn.ExtendedDnOid, false, LdapAsn.ExtendedDnValue()));
        return found;
    }

    public async Task<byte[]?> ReadDaclAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        byte[]? found = null;
        await SearchPagesAsync(distinguishedName, LdapScope.Base, "(objectClass=*)", ["nTSecurityDescriptor"], 1, entry =>
        {
            found = entry.FirstBytes("nTSecurityDescriptor");
            return false;
        }, cancellationToken, new Novell.Directory.Ldap.LdapControl(LdapAsn.SdFlagsOid, true, LdapAsn.DaclOnlyValue()));
        return found;
    }

    public Task SearchEachAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, Func<LdapEntry, bool> onEntry, CancellationToken cancellationToken) =>
        SearchPagesAsync(baseDn, scope, filter, attributes, 0, onEntry, cancellationToken);

    // Hands each entry over as its page arrives; once onEntry says stop, the rest of that page is read and dropped and no
    // further page is asked for.
    private async Task SearchPagesAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, Func<LdapEntry, bool> onEntry, CancellationToken cancellationToken,
        Novell.Directory.Ldap.LdapControl? extra = null)
    {
        var taken = 0;
        var more = true;
        var cookie = Array.Empty<byte>();
        var paged = scope != LdapScope.Base;
        do
        {
            var constraints = new LdapSearchConstraints
            {
                MaxResults = 0,
                BatchSize = 0,
                ReferralFollowing = false,
                TimeLimit = TimeoutMilliseconds,
                ServerTimeLimit = TimeoutMilliseconds / 1000,
            };
            var controls = new List<Novell.Directory.Ldap.LdapControl>();
            if (paged)
            {
                var size = sizeLimit > 0 ? Math.Clamp(sizeLimit - taken, 1, PageSize) : PageSize;
                controls.Add(new Novell.Directory.Ldap.LdapControl(LdapAsn.PagedResultsOid, false, LdapAsn.PagedResults(size, cookie)));
            }

            if (extra is not null)
            {
                controls.Add(extra);
            }

            if (controls.Count > 0)
            {
                constraints.SetControls([.. controls]);
            }

            try
            {
                var results = await connection.SearchAsync(baseDn, Scope(scope), filter, [.. attributes], false, constraints, cancellationToken);
                while (await results.HasMoreAsync(cancellationToken))
                {
                    Novell.Directory.Ldap.LdapEntry entry;
                    try
                    {
                        entry = await results.NextAsync(cancellationToken);
                    }
                    catch (LdapReferralException)
                    {
                        // Active Directory refers searches from the domain root to its other partitions; SHIP stays in the domain.
                        continue;
                    }

                    if (more)
                    {
                        taken++;
                        more = onEntry(ToEntry(entry));
                    }
                }

                cookie = paged
                    ? LdapAsn.PagedResultsCookie(results.ResponseControls?.FirstOrDefault(control => control.Id == LdapAsn.PagedResultsOid)?.GetValue())
                    : [];
            }
            catch (LdapException ex) when (ex is not LdapReferralException)
            {
                throw Map(ex);
            }
        }
        while (cookie.Length > 0 && more);
    }

    public async Task ModifyAsync(string distinguishedName, IReadOnlyList<LdapModification> modifications, LdapControl? control, CancellationToken cancellationToken)
    {
        var constraints = new LdapConstraints { TimeLimit = TimeoutMilliseconds, ReferralFollowing = false };
        if (control is not null)
        {
            constraints.SetControls(new Novell.Directory.Ldap.LdapControl(control.Oid, control.IsCritical, control.Value));
        }

        try
        {
            await connection.ModifyAsync(distinguishedName, [.. modifications.Select(ToNovell)], constraints, cancellationToken);
        }
        catch (LdapException ex)
        {
            throw Map(ex);
        }
    }

    public async Task AddAsync(string distinguishedName, IReadOnlyList<LdapModification> attributes, CancellationToken cancellationToken)
    {
        var set = new LdapAttributeSet();
        foreach (var attribute in attributes)
        {
            set.Add(ToAttribute(attribute));
        }

        try
        {
            await connection.AddAsync(new Novell.Directory.Ldap.LdapEntry(distinguishedName, set), cancellationToken);
        }
        catch (LdapException ex)
        {
            throw Map(ex);
        }
    }

    public async Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        try
        {
            await connection.DeleteAsync(distinguishedName, cancellationToken);
        }
        catch (LdapException ex)
        {
            throw Map(ex);
        }
    }

    public async Task PasswordModifyAsync(string userDn, string? oldPassword, string newPassword, CancellationToken cancellationToken)
    {
        var value = LdapAsn.PasswordModify(userDn, oldPassword, newPassword);
        try
        {
            var response = await connection.ExtendedOperationAsync(new LdapExtendedOperation(LdapAsn.PasswordModifyOid, value), cancellationToken);
            if (response is not null && response.ResultCode != LdapResultCodes.Success)
            {
                throw new LdapResultException(response.ResultCode, response.ErrorMessage);
            }
        }
        catch (LdapException ex)
        {
            throw Map(ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    public void Dispose()
    {
        try
        {
            connection.Disconnect();
        }
        catch (LdapException)
        {
            // Already gone.
        }

        connection.Dispose();
    }

    private static int Scope(LdapScope scope) => scope switch
    {
        LdapScope.Base => LdapConnection.ScopeBase,
        LdapScope.OneLevel => LdapConnection.ScopeOne,
        _ => LdapConnection.ScopeSub,
    };

    private static LdapEntry ToEntry(Novell.Directory.Ldap.LdapEntry entry)
    {
        var attributes = new Dictionary<string, IReadOnlyList<byte[]>>(StringComparer.OrdinalIgnoreCase);
        foreach (var attribute in entry.GetAttributeSet())
        {
            attributes[attribute.Name] = attribute.ByteValueArray;
        }

        return new LdapEntry(entry.Dn, attributes);
    }

    private static Novell.Directory.Ldap.LdapModification ToNovell(LdapModification modification) =>
        new(modification.Kind switch
        {
            LdapModificationKind.Add => Novell.Directory.Ldap.LdapModification.Add,
            LdapModificationKind.Delete => Novell.Directory.Ldap.LdapModification.Delete,
            _ => Novell.Directory.Ldap.LdapModification.Replace,
        }, ToAttribute(modification));

    private static LdapAttribute ToAttribute(LdapModification modification)
    {
        var attribute = new LdapAttribute(modification.Attribute);
        foreach (var value in modification.Values)
        {
            attribute.AddValue(value);
        }

        return attribute;
    }

    private static LdapResultException Map(LdapException ex) => new(ex.ResultCode, ex.LdapErrorMessage ?? ex.Message, ex);
}
