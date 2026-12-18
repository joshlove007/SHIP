using System.Globalization;

namespace Ship.Broker.Core.Queries;

/// <summary>The moment a query runs and the values given for its parameters.</summary>
internal sealed record QueryContext(DateTimeOffset Now, IReadOnlyDictionary<string, string> Values, TimeSpan? MaxPasswordAge = null)
{
    public int Days(string name) => int.Parse(Values[name], NumberStyles.None, CultureInfo.InvariantCulture);

    public string Text(string name) => Values[name];

    /// <summary>The moment <paramref name="days"/> days before now, as a FILETIME (for lastLogonTimestamp, pwdLastSet).</summary>
    public string FileTimeDaysAgo(int days) => QueryText.FileTime(Now.AddDays(-days));

    /// <summary>The same moment as a generalized time (for whenCreated, whenChanged).</summary>
    public string GeneralizedDaysAgo(int days) => QueryText.GeneralizedTime(Now.AddDays(-days));
}
