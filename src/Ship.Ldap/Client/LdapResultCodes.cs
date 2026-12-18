namespace Ship.Ldap.Client;

/// <summary>The LDAP result codes SHIP handles (RFC 4511).</summary>
internal static class LdapResultCodes
{
    public const int Success = 0;
    public const int OperationsError = 1;
    public const int ProtocolError = 2;
    public const int SizeLimitExceeded = 4;
    public const int AuthMethodNotSupported = 7;
    public const int StrongAuthRequired = 8;
    public const int Referral = 10;
    public const int AdminLimitExceeded = 11;
    public const int ConfidentialityRequired = 13;
    public const int NoSuchAttribute = 16;
    public const int UndefinedAttributeType = 17;
    public const int ConstraintViolation = 19;
    public const int AttributeOrValueExists = 20;
    public const int InvalidAttributeSyntax = 21;
    public const int NoSuchObject = 32;
    public const int InvalidDnSyntax = 34;
    public const int InvalidCredentials = 49;
    public const int InsufficientAccessRights = 50;
    public const int Busy = 51;
    public const int Unavailable = 52;
    public const int UnwillingToPerform = 53;
    public const int ObjectClassViolation = 65;
    public const int EntryAlreadyExists = 68;

    /// <summary>Not a server answer: the connection failed, timed out or its TLS check failed.</summary>
    public const int ConnectError = 91;
}
