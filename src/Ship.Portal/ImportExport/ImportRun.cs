using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.ImportExport;

/// <summary>
/// Applying a previewed import a few rows at a time, for the Import page: each part's results as they come, and a stop that
/// lets only the part already sent finish. Stopped (or cut short by a refusal), the plan is closed on the broker so the rest
/// is never applied later. The page stops it when it's left, so no more accounts are created whose new passwords nobody
/// could see.
/// </summary>
internal sealed class ImportRun(
    Func<IReadOnlyList<AdminImportApplyRow>, Task<BrokerResult<AdminImportApplyResult>>> apply,
    Func<Task<BrokerResult<AdminImportSummary>>> finish)
{
    private volatile bool _stopRequested;

    public bool StopRequested => _stopRequested;

    public Dictionary<int, AdminImportOutcome> Outcomes { get; } = [];

    public AdminImportSummary? Summary { get; private set; }

    /// <summary>The refusal that cut the run short, if any.</summary>
    public BrokerResult<AdminImportApplyResult>? Refused { get; private set; }

    public void Stop() => _stopRequested = true;

    /// <summary>Applies <paramref name="rows"/> in parts of <paramref name="chunk"/>, calling <paramref name="progress"/> after each.</summary>
    public async Task RunAsync(IReadOnlyList<AdminImportApplyRow> rows, int chunk, Action progress)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(progress);
        foreach (var part in rows.Chunk(chunk))
        {
            if (_stopRequested)
            {
                break;
            }

            var result = await apply(part);
            if (result.Value is not { } applied)
            {
                Refused = result;
                break;
            }

            foreach (var outcome in applied.Rows)
            {
                Outcomes[outcome.Line] = outcome;
            }

            Summary = applied.Summary;
            progress();
        }

        // Stopped, or a part was refused: close the plan so the rest isn't applied later.
        Summary ??= (await finish()).Value;
    }
}
