using System.Formats.Asn1;
using System.Text;

namespace Ship.Ldap.Client;

/// <summary>The BER values of the LDAP controls and extended operations SHIP sends.</summary>
internal static class LdapAsn
{
    /// <summary>The simple paged results control (RFC 2696).</summary>
    public const string PagedResultsOid = "1.2.840.113556.1.4.319";

    /// <summary>The Password Modify extended operation (RFC 3062).</summary>
    public const string PasswordModifyOid = "1.3.6.1.4.1.4203.1.11.1";

    /// <summary>LDAP_SERVER_POLICY_HINTS: makes an Active Directory reset honour password history too.</summary>
    public const string PolicyHintsOid = "1.2.840.113556.1.4.2239";

    public static LdapControl PolicyHints { get; } = new(PolicyHintsOid, IsCritical: false, [0x30, 0x03, 0x02, 0x01, 0x01]);

    /// <summary><c>SEQUENCE { size INTEGER, cookie OCTET STRING }</c>.</summary>
    public static byte[] PagedResults(int size, ReadOnlySpan<byte> cookie)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        writer.PushSequence();
        writer.WriteInteger(size);
        writer.WriteOctetString(cookie);
        writer.PopSequence();
        return writer.Encode();
    }

    /// <summary>The cookie of a paged results response control; empty when the search is complete.</summary>
    public static byte[] PagedResultsCookie(byte[]? value)
    {
        if (value is null)
        {
            return [];
        }

        var reader = new AsnReader(value, AsnEncodingRules.BER);
        var sequence = reader.ReadSequence();
        _ = sequence.ReadInteger();
        return sequence.ReadOctetString();
    }

    /// <summary>
    /// <c>PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OPTIONAL, oldPasswd [1] OPTIONAL, newPasswd [2] OPTIONAL }</c>.
    /// The caller clears the returned bytes.
    /// </summary>
    public static byte[] PasswordModify(string userDn, string? oldPassword, string newPassword)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        writer.PushSequence();
        Write(0, userDn);
        if (oldPassword is not null)
        {
            Write(1, oldPassword);
        }

        Write(2, newPassword);
        writer.PopSequence();
        var encoded = writer.Encode();
        writer.Reset();
        return encoded;

        void Write(int tag, string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            try
            {
                writer.WriteOctetString(bytes, new Asn1Tag(TagClass.ContextSpecific, tag));
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }
}
