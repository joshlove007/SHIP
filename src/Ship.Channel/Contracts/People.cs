namespace Ship.Channel;

/// <summary>
/// People search: finding colleagues in the directory. Every operation takes the signed-in user's
/// <see cref="SessionRequest"/>, and the broker reads the directory as that user, so Active Directory's own permissions
/// decide what each person can see. The broker's policy decides which attributes are searched and shown.
/// </summary>
public static class PeopleOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="PeopleOptions"/>. Never fails when the feature is off; it says so instead.</summary>
    public const string Options = "people.options";

    /// <summary><see cref="PeopleSearchRequest"/> → <see cref="PeopleSearchResult"/>.</summary>
    public const string Search = "people.search";

    /// <summary><see cref="PersonRequest"/> → <see cref="PersonDetails"/>.</summary>
    public const string Get = "people.get";

    /// <summary><see cref="PersonPhotoRequest"/> → <see cref="PersonPhoto"/>.</summary>
    public const string Photo = "people.photo";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to people search. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class PeopleErrorCodes
{
    /// <summary>People search is turned off in the broker's policy.</summary>
    public const string Disabled = "people_disabled";

    /// <summary>The search text is shorter than the broker's minimum.</summary>
    public const string QueryTooShort = "people_query_too_short";

    /// <summary>No such person, or the signed-in user can't see them.</summary>
    public const string NotFound = "people_not_found";

    /// <summary>The broker's people settings can't be applied safely (for example an excluded group doesn't exist), so it refuses rather than show too much.</summary>
    public const string Misconfigured = "people_misconfigured";
}

/// <summary>How the portal shows and links a value.</summary>
public enum PersonFieldKind
{
    Text,

    /// <summary>An email address (offered as a mailto: link).</summary>
    Email,

    /// <summary>A phone number (offered as a tel: link).</summary>
    Phone,
}

/// <summary>What the signed-in user may do with people search, for the portal's links and search box. The broker still checks every call.</summary>
public sealed record PeopleOptions(bool Enabled, int MinQueryLength, bool ShowPhotos, bool ShowOrgChart);

/// <summary>Payload of <see cref="PeopleOperations.Search"/>. Pages are zero-based; at most <see cref="MaxPageSize"/> results each.</summary>
/// <param name="Personal">Home mode: don't search or show job title, department or company (see <see cref="PersonRequest"/>).</param>
public sealed record PeopleSearchRequest(SessionRequest Session, string? Query, int Page = 0, int PageSize = PeopleSearchRequest.DefaultPageSize, bool Personal = false)
{
    public const int DefaultPageSize = 24;
    public const int MaxPageSize = 48;
    public const int MaxQueryLength = 128;

    // The query can be someone's name; keep it out of logs.
    public override string ToString() => $"{nameof(PeopleSearchRequest)} {{ Page = {Page}, PageSize = {PageSize} }}";
}

/// <param name="Truncated">More people matched than the broker's result limit; the user should narrow the search down.</param>
public sealed record PeopleSearchResult(IReadOnlyList<PersonCard> People, int Page, int PageSize, bool HasMore, bool Truncated);

/// <summary>One attribute as the broker's policy labels it. Multi-valued attributes have several values.</summary>
public sealed record PersonField(string Attribute, string Label, PersonFieldKind Kind, IReadOnlyList<string> Values);

/// <summary>
/// A person in a list. <see cref="Id"/> (the objectGUID) is how the portal names this person in later requests; the broker
/// never acts on a distinguished name the portal sends. <see cref="Fields"/> are the policy's result fields, in order.
/// </summary>
public sealed record PersonCard(Guid Id, string Name, IReadOnlyList<PersonField> Fields);

/// <summary>Payload of <see cref="PeopleOperations.Get"/>.</summary>
/// <param name="Personal">Home mode: leave job title, department and company out. It only ever narrows what the policy allows.</param>
/// <param name="Id">The person's objectGUID, as returned in an earlier result.</param>
public sealed record PersonRequest(SessionRequest Session, Guid Id, bool Personal = false);

/// <summary>A person's card: the policy's detail fields in order, and where they sit in the organization.</summary>
/// <param name="Managers">Their manager, that manager's manager and so on up to the top, as far as the user can see. Empty when the org chart is off.</param>
/// <param name="DirectReports">The people whose manager they are. Empty when the org chart is off.</param>
public sealed record PersonDetails(
    PersonCard Person,
    IReadOnlyList<PersonField> Fields,
    IReadOnlyList<PersonCard> Managers,
    IReadOnlyList<PersonCard> DirectReports);

/// <summary>Payload of <see cref="PeopleOperations.Photo"/>.</summary>
/// <param name="Large">The full photo (jpegPhoto) for a profile card rather than the thumbnail for a list.</param>
public sealed record PersonPhotoRequest(SessionRequest Session, Guid Id, bool Large = false);

/// <summary>The photo as a data URL (image/jpeg, image/png or image/gif).</summary>
public sealed record PersonPhoto(string DataUrl);
