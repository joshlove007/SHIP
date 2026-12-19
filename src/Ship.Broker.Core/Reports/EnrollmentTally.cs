using Ship.Channel;

namespace Ship.Broker.Core.Reports;

/// <summary>What one user has set up, for the enrollment report.</summary>
public sealed record EnrolledUser(string Location, bool RecoveryEmail, bool Authenticator, bool SecurityQuestions, bool PushChannel)
{
    /// <summary>At least one way to recover a forgotten password.</summary>
    public bool Any => RecoveryEmail || Authenticator || SecurityQuestions || PushChannel;
}

/// <summary>Adds up <see cref="EnrolledUser"/>s, in total and per OU (most users first, then by name).</summary>
public static class EnrollmentTally
{
    public const string AllLocations = "All users";

    public static (AdminEnrollmentRow Total, IReadOnlyList<AdminEnrollmentRow> ByOu) Count(IReadOnlyCollection<EnrolledUser> users)
    {
        ArgumentNullException.ThrowIfNull(users);
        var byOu = users
            .GroupBy(user => user.Location, StringComparer.OrdinalIgnoreCase)
            .Select(group => Row(group.First().Location, [.. group]))
            .OrderByDescending(row => row.Users)
            .ThenBy(row => row.Location, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        return (Row(AllLocations, users), byOu);
    }

    private static AdminEnrollmentRow Row(string location, IReadOnlyCollection<EnrolledUser> users) => new(
        location,
        users.Count,
        users.Count(user => user.RecoveryEmail),
        users.Count(user => user.Authenticator),
        users.Count(user => user.SecurityQuestions),
        users.Count(user => user.PushChannel),
        users.Count(user => user.Any));
}
