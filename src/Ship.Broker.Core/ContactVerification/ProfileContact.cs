using Ship.Broker.Core.Profile;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>The checks both steps of confirming a new recovery email in My profile share.</summary>
internal static class ProfileContact
{
    /// <summary>The field, when it's one a code can confirm: only email addresses, since the broker has no way to text a phone.</summary>
    public static ProfileField? Field(string? attribute) => ProfileFields.Find(attribute) is { Kind: ProfileFieldKind.Email } field ? field : null;

    /// <summary>One active code per account and attribute; a new address replaces the code for the old one.</summary>
    public static string Purpose(ProfileField field) => "contact:" + field.Attribute;

    /// <summary>
    /// Null when <paramref name="value"/> may be saved to <paramref name="field"/> of <paramref name="account"/>; otherwise the
    /// refusal. The same checks as saving it directly, the account's own domain included (a recovery email there is no way to
    /// recover a lost account).
    /// </summary>
    public static BrokerResponse? Check(BrokerRequest request, ProfilePolicy policy, ProfileField field, string value, DirectoryAccount account)
    {
        if (!policy.Editable.Contains(field.Attribute))
        {
            return BrokerResponse.Fail(request.Id, ProfileErrorCodes.NotEditable, "That detail can't be changed here.");
        }

        var check = Checked(field, value, account);
        return !check.IsValid ? BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: {check.Error}")
            : check.Value is null ? BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: enter the new address.")
            : null;
    }

    /// <summary>The address as it's saved, once <see cref="Check"/> passed.</summary>
    public static string Address(ProfileField field, string value, DirectoryAccount account) => Checked(field, value, account).Value!;

    private static ProfileFieldCheck Checked(ProfileField field, string value, DirectoryAccount account) =>
        ProfileFields.Check(field, value, [ProfileFields.DomainOf(account.UserPrincipalName)]);
}
