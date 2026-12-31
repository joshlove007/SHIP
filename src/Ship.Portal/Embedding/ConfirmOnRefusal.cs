using Microsoft.AspNetCore.Components.Server.Circuits;
using Ship.Channel;

namespace Ship.Portal.Embedding;

/// <summary>
/// Carries a refused save on: when the broker refuses a request for want of a confirm, the circuit's page asks
/// ("Confirm it's you") and <see cref="Broker.BrokerClient"/> sends the same request again. The broker client is shared by
/// every circuit, so this marks which circuit a call comes from. Nothing here unlocks anything: the broker decides again.
/// </summary>
internal sealed class ConfirmOnRefusal : CircuitHandler
{
    /// <summary>The error a page gets when the person didn't confirm.</summary>
    public const string Cancelled = "confirm_cancelled";

    public const string CancelledMessage = "Nothing was changed, because you didn't confirm it's you.";

    private static readonly AsyncLocal<ConfirmOnRefusal?> Circuit = new();

    private Task<InlineConfirmResult>? _asking;

    public static ConfirmOnRefusal? Current => Circuit.Value;

    /// <summary>Set by the layout once it can show a dialog (<c>ConfirmHost</c>).</summary>
    public Func<Task<InlineConfirmResult>>? Ask { get; set; }

    public static bool IsRefusal(string? errorCode) => errorCode is AdminErrorCodes.ReauthenticationRequired or
        AuthenticatorErrorCodes.ReauthenticationRequired or ProfileErrorCodes.ReauthenticationRequired or
        PushChannelErrorCodes.ReauthenticationRequired or QuestionsErrorCodes.ReauthenticationRequired or
        PasskeyErrorCodes.ReauthenticationRequired;

    /// <summary>Asks once, however many requests are waiting on it.</summary>
    public Task<InlineConfirmResult> AskAsync()
    {
        if (Ask is not { } ask)
        {
            return Task.FromResult(InlineConfirmResult.Unavailable);
        }

        return _asking is { IsCompleted: false } open ? open : _asking = ask();
    }

    /// <summary>Makes calls made from here count as this circuit's, until disposed.</summary>
    internal IDisposable Enter()
    {
        var before = Circuit.Value;
        Circuit.Value = this;
        return new Leave(before);
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            using (Enter())
            {
                await next(context);
            }
        };

    private sealed class Leave(ConfirmOnRefusal? before) : IDisposable
    {
        public void Dispose() => Circuit.Value = before;
    }
}
