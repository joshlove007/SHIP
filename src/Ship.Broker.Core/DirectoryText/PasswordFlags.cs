namespace Ship.Broker.Core.DirectoryText;

/// <summary>What AD's password attributes mean for whether a user has to change their password, the way Windows reads them.</summary>
public static class PasswordFlags
{
    /// <summary>The userAccountControl bit for "password never expires" (DONT_EXPIRE_PASSWORD).</summary>
    public const int DontExpirePassword = 0x10000;

    /// <summary>The userAccountControl bit for "smart card is required" (SMARTCARD_REQUIRED).</summary>
    public const int SmartcardRequired = 0x40000;

    /// <summary>
    /// Whether the password has to be changed at the next sign-in: pwdLastSet is 0, unless "password never expires" is set,
    /// which Windows lets win over it.
    /// </summary>
    public static bool MustChange(string? pwdLastSet, int userAccountControl) =>
        pwdLastSet == "0" && (userAccountControl & DontExpirePassword) == 0;
}