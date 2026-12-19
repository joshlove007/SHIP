using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.BotCheck;

/// <summary>The <c>ProofOfWork</c> broker policy as the portal applies it.</summary>
internal interface IBotCheckSettings
{
    ValueTask<ProofOfWorkSettings> GetAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Asks the broker for the bot check settings and keeps them for <see cref="Fresh"/>; one request at a time, however many
/// forms ask. When the broker can't answer (or answers with values outside the policy's ranges) the defaults apply, with the
/// check on: never "off" because something couldn't be read.
/// </summary>
internal sealed partial class BrokerBotCheckSettings(BrokerClient broker, TimeProvider time, ILogger<BrokerBotCheckSettings> logger) : IBotCheckSettings
{
    public static readonly TimeSpan Fresh = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromSeconds(5);

    /// <summary>The policy's defaults (<c>Ship.Broker.Core.ProofOfWork.ProofOfWorkPolicy</c>).</summary>
    public static readonly ProofOfWorkSettings Defaults = new(true, 18, 22, 3);

    private readonly Lock _gate = new();
    private ProofOfWorkSettings? _current;
    private DateTimeOffset _until;
    private Task<ProofOfWorkSettings>? _refresh;

    public async ValueTask<ProofOfWorkSettings> GetAsync(CancellationToken cancellationToken)
    {
        Task<ProofOfWorkSettings> refresh;
        lock (_gate)
        {
            if (_current is { } current && time.GetUtcNow() < _until)
            {
                return current;
            }

            // Task.Run so the refresh never finishes inside this lock and leaves itself behind as _refresh.
            refresh = _refresh ??= Task.Run(RefreshAsync);
        }

        return await refresh.WaitAsync(cancellationToken);
    }

    private async Task<ProofOfWorkSettings> RefreshAsync()
    {
        try
        {
            ProofOfWorkSettings settings;
            TimeSpan keep;
            // Not the caller's token: other forms wait for this same answer. CallAsync answers broker problems with an error code.
            var result = await broker.CallAsync<ProofOfWorkSettings>(ProofOfWorkOperations.GetSettings, null, CancellationToken.None);
            if (result.Value is { } value && IsSound(value))
            {
                (settings, keep) = (value, Fresh);
            }
            else
            {
                LogSettingsUnavailable(logger, result.ErrorCode ?? "out_of_range");
                (settings, keep) = (Defaults, RetryAfterFailure);
            }

            lock (_gate)
            {
                _current = settings;
                _until = time.GetUtcNow() + keep;
            }

            return settings;
        }
        finally
        {
            lock (_gate)
            {
                _refresh = null;
            }
        }
    }

    internal static bool IsSound(ProofOfWorkSettings settings) =>
        settings.BaseDifficulty is >= BotCheckService.MinimumDifficulty and <= BotCheckService.MaximumDifficulty &&
        settings.MaxDifficulty is >= BotCheckService.MinimumDifficulty and <= BotCheckService.MaximumDifficulty &&
        settings.MaxDifficulty >= settings.BaseDifficulty &&
        settings.SignInAfterFailures is >= 0 and <= 100;

    [LoggerMessage(EventId = 1403, Level = LogLevel.Warning, Message = "The bot check settings couldn't be read from the broker ({Reason}), so the defaults apply, with the check on.")]
    private static partial void LogSettingsUnavailable(ILogger logger, string reason);
}
