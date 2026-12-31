using System.Formats.Asn1;
using System.Text;

namespace Ship.Ldap.Client;

/// <summary>The BER values of the LDAP controls and extended operations SHIP sends.</summary>
internal static class LdapAsn
{
    /// <summary>The simple paged results control (RFC 2696).</summary>
    public const string PagedResultsOid = "1.2.840.113556.1.4.319";

    /// <summary>The extended DN control (LDAP_SERVER_EXTENDED_DN_OID), asked for with the value 1: GUIDs and SIDs as text.</summary>
    public const string ExtendedDnOid = "1.2.840.113556.1.4.529";

    /// <summary>The control's value: <c>SEQUENCE { flag INTEGER 1 }</c>, which asks for the GUID in its text form.</summary>
    public static byte[] ExtendedDnValue() => [0x30, 0x03, 0x02, 0x01, 0x01];

    /// <summary>The security descriptor flags control (LDAP_SERVER_SD_FLAGS_OID): which parts of nTSecurityDescriptor to return.</summary>
    public const string SdFlagsOid = "1.2.840.113556.1.4.801";

    /// <summary>The control's value: <c>SEQUENCE { flags INTEGER 4 }</c>, the DACL alone.</summary>
    public static byte[] DaclOnlyValue() => [0x30, 0x03, 0x02, 0x01, 0x04];

    /// <summary>The Password Modify extended operation (RFC 3062).</summary>
    public const string PasswordModifyOid = "1.3.6.1.4.1.4203.1.11.1";

    /// <summary>LDAP_SERVER_POLICY_HINTS: makes an Active Directory reset honour password history too.</summary>
    public const string PolicyHintsOid = "1.2.840.113556.1.4.2239";

    public static LdapControl PolicyHints { get; } = new(PolicyHintsOid, IsCritical: false, [0x30, 0x03, 0x02, 0x01, 0x01]);

    /// <summary>The password policy request and response control (ppolicy); the request has no value.</summary>
    public const string PasswordPolicyOid = "1.3.6.1.4.1.42.2.27.8.5.1";

    /// <summary>
    /// <c>PasswordPolicyResponseValue ::= SEQUENCE { warning [0] CHOICE { timeBeforeExpiration [0] INTEGER,
    /// graceAuthNsRemaining [1] INTEGER } OPTIONAL, error [1] ENUMERATED OPTIONAL }</c>. Null when there's no value;
    /// <see cref="PasswordPolicyResponse.Malformed"/> when it can't be read.
    /// </summary>
    public static PasswordPolicyResponse? PasswordPolicy(byte[]? value)
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            var reader = new AsnReader(value, AsnEncodingRules.BER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            int? before = null, grace = null, error = null;
            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                var warning = sequence.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                var tag = warning.PeekTag();
                if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    before = (int)warning.ReadInteger(tag);
                }
                else if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
                {
                    grace = (int)warning.ReadInteger(tag);
                }
                else
                {
                    return new PasswordPolicyResponse(null, null, null, Malformed: true);
                }

                warning.ThrowIfNotEmpty();
            }

            if (sequence.HasData)
            {
                // ENUMERATED under an implicit context tag reads like an INTEGER.
                error = (int)sequence.ReadInteger(new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            sequence.ThrowIfNotEmpty();
            return new PasswordPolicyResponse(before, grace, error);
        }
        catch (Exception ex) when (ex is AsnContentException or OverflowException or InvalidCastException)
        {
            return new PasswordPolicyResponse(null, null, null, Malformed: true);
        }
    }

    /// <summary>A response control value, for tests and fakes.</summary>
    public static byte[] PasswordPolicy(int? graceAuthNsRemaining, int? timeBeforeExpiration, int? error)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        writer.PushSequence();
        if (graceAuthNsRemaining is not null || timeBeforeExpiration is not null)
        {
            writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            writer.WriteInteger(graceAuthNsRemaining ?? timeBeforeExpiration!.Value, new Asn1Tag(TagClass.ContextSpecific, graceAuthNsRemaining is not null ? 1 : 0));
            writer.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        }

        if (error is { } code)
        {
            // ENUMERATED and INTEGER have the same content; the context tag replaces either.
            writer.WriteInteger(code, new Asn1Tag(TagClass.ContextSpecific, 1));
        }

        writer.PopSequence();
        return writer.Encode();
    }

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
