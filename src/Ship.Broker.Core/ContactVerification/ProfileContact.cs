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

    /// <summary>Null when <paramref name="value"/> may be saved to <paramref name="field"/>; otherwise the refusal.</summary>
    public static BrokerResponse? Check(BrokerRequest request, ProfilePolicy policy, ProfileField field, string value)
    {
        if (!policy.Editable.Contains(field.Attribute))
        {
            return BrokerResponse.Fail(request.Id, ProfileErrorCodes.NotEditable, "That detail can't be changed here.");
        }

        var check = ProfileFields.Check(field, value);
        return !check.IsValid ? BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: {check.Error}")
            : check.Value is null ? BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: enter the new address.")
            : null;
    }
}
