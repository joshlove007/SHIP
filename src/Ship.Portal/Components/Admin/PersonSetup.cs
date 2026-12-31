using System.Security.Claims;
using Ship.Channel;
using Ship.Core.Directory;
using Ship.Core.Naming;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// Where a kid's new account goes and what it's made from, as the Family settings say.
/// </summary>
/// <param name="Places">The kids' OUs, plus the template's OU when it's inside them.</param>
/// <param name="Ou">The one to use unless the admin picks another of <see cref="Places"/>.</param>
/// <param name="Template">The template to create from; null when none is set or it can't be used now.</param>
internal sealed record KidPlacement(
    List<AdminObjectSummary> Places, Guid? Ou, string? PlaceNote, string? Template, string? TemplateProblem, string UpnSuffix);

/// <summary>What the pages that create people (Family's New kid, and Home mode's Add a person) work out the same way.</summary>
internal static class PersonSetup
{
    /// <summary>The top-level OU Home mode puts people in (SHIP Directory makes it).</summary>
    public const string PeopleOu = "People";

    /// <summary>The container used when there's no People OU.</summary>
    public const string UsersContainer = "Users";

    /// <summary>The group everyone added in Home mode joins, when it exists (see <see cref="Apps.HomeGroups"/>).</summary>
    public const string EveryoneGroup = "HomePort Users";

    /// <summary>A username from a person's names, the way the Family settings' <paramref name="scheme"/> says.</summary>
    public static string SuggestUsername(string? scheme, string? first, string? last)
    {
        var given = AccountNameGenerator.ToLoginPart(first ?? string.Empty);
        var surname = AccountNameGenerator.ToLoginPart(last ?? string.Empty);
        var name = scheme switch
        {
            "First" => given,
            "FirstLast" => given + surname,
            _ => surname.Length == 0 ? given : given.Length == 0 ? surname : $"{given}.{surname}",
        };
        return name[..Math.Min(name.Length, AccountNameGenerator.SamAccountNameMaxLength)].TrimEnd('.');
    }

    /// <summary><paramref name="username"/> with <paramref name="number"/> after it, still short enough.</summary>
    public static string Numbered(string username, int number)
    {
        var suffix = number.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return username[..Math.Min(username.Length, AccountNameGenerator.SamAccountNameMaxLength - suffix.Length)].TrimEnd('.') + suffix;
    }

    public static string DisplayName(string? first, string? last) =>
        string.Join(' ', new[] { first?.Trim(), last?.Trim() }.Where(part => !string.IsNullOrEmpty(part)));

    /// <summary>
    /// Where a grown-up's account goes: the People OU, else the Users container, else the top of the domain, and never inside a
    /// kids' OU (parents could then act on it). Null when every one of them is.
    /// </summary>
    public static AdminObjectSummary? AdultPlace(
        IEnumerable<AdminObjectSummary> peopleSearch, IEnumerable<AdminObjectSummary> usersSearch, AdminObjectSummary root, IReadOnlyList<AdminObjectSummary> kidOus) =>
        new[]
        {
            peopleSearch.FirstOrDefault(item => item.Kind == AdminObjectKind.OrganizationalUnit && string.Equals(item.Name, PeopleOu, StringComparison.OrdinalIgnoreCase)),
            usersSearch.FirstOrDefault(item => item.Kind == AdminObjectKind.Container && string.Equals(item.Name, UsersContainer, StringComparison.OrdinalIgnoreCase)),
            root,
        }.FirstOrDefault(place => place is not null && !kidOus.Any(ou => LdapDn.IsWithin(place.DistinguishedName, ou.DistinguishedName)));

    /// <summary>Where a kid goes: the Family template's OU when it's inside the kids' OUs, else the first of them.</summary>
    /// <param name="options">What the broker offers for a new user; null when it couldn't say.</param>
    public static KidPlacement PlaceKid(FamilyAdminOverview overview, AdminCreateOptions? options)
    {
        var places = new List<AdminObjectSummary>(overview.KidOus);
        Guid? chosen = null;
        string? note = null, templateName = null, problem = null;
        var suffix = options?.UpnSuffixes is [var first, ..] ? first : string.Empty;
        if (overview.Template is { } name && options?.Templates.FirstOrDefault(item => string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase)) is { } template)
        {
            templateName = template.Problem is null ? template.Name : null;
            problem = template.Problem;
            suffix = template.UpnSuffix ?? suffix;
            // Only somewhere inside the kids' OUs: anywhere else, linking parents and setting hours would be refused.
            if (template.DefaultContainer is { } container && template.Problem is null)
            {
                // Shown like the kids' OUs: the path of the OU itself, not of what it's in.
                var place = container with { Location = $"{container.Location}/{container.Name}" };
                if (overview.KidOus.Any(ou => LdapDn.IsWithin(place.DistinguishedName, ou.DistinguishedName)))
                {
                    if (!places.Any(item => item.Id == place.Id))
                    {
                        places.Insert(0, place);
                    }

                    chosen = place.Id;
                }
                else
                {
                    note = $"The template puts accounts in {place.Location}, which isn't inside the kids' OUs, so choose one of these instead.";
                }
            }
        }
        else if (overview.Template is not null)
        {
            problem = "it isn't one of the user templates in Object templates";
        }

        return new KidPlacement(places, chosen ?? places.FirstOrDefault()?.Id, note, templateName, problem, suffix);
    }

    /// <summary>
    /// What follows creating a kid's account: linking the parents and setting the hours. The account exists by now, so this
    /// only adds to it, and returns what didn't work.
    /// </summary>
    public static async Task<List<string>> FinishKidAsync(
        FamilyClient family, ClaimsPrincipal user, AdminObjectSummary kid, IReadOnlyList<Guid> parents, IReadOnlyList<string> schedules, Func<string, Task> record)
    {
        var notes = new List<string>();
        if (parents.Count > 0)
        {
            var linked = await family.SetParentsAsync(user, kid.Id, parents, CancellationToken.None);
            if (linked.Value is null)
            {
                notes.Add($"linking the parent failed ({ShipText.Describe(linked.ErrorCode, linked.ErrorMessage)})");
            }
            else
            {
                await record($"linked parents to the kid's account {kid.Name}");
            }
        }

        if (schedules.Count > 0)
        {
            var hours = await family.SetScheduleAsync(user, kid.Id, FamilyHoursMode.Schedule, schedules, null, false, CancellationToken.None);
            if (hours.Value is null)
            {
                notes.Add($"applying the schedules failed ({ShipText.Describe(hours.ErrorCode, hours.ErrorMessage)})");
            }
            else
            {
                await record($"set sign-in hours of the kid's account {kid.Name}");
            }
        }

        return notes;
    }
}
