namespace Ship.Tests.Broker;

/// <summary>Waits for work the broker does in the background (mail, pushes) without guessing how long a busy machine needs.</summary>
internal static class Settling
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    /// <summary>Gives anything beyond what was expected a moment to show up too, so a test still sees one sent too many.</summary>
    private static readonly TimeSpan Quiet = TimeSpan.FromMilliseconds(100);

    /// <summary>
    /// <paramref name="count"/> once it reached <paramref name="expected"/> (or <see cref="Limit"/> passed, and the test's own
    /// assertion reports the shortfall) and then stayed put for a moment.
    /// </summary>
    public static async Task<int> CountAsync(Func<int> count, int expected)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (count() < expected && waited.Elapsed < Limit)
        {
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        await Task.Delay(Quiet, TestContext.Current.CancellationToken);
        return count();
    }
}
