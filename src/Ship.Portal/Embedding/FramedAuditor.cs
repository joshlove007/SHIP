using System.Security.Claims;
using Ship.Portal.Components.Layout;

namespace Ship.Portal.Embedding;

/// <summary>
/// The portal's record of sensitive changes made inside a home portal's frame (event 8028): what, by whom, and in which host
/// when that's known (<see cref="FrameHost"/>). The change itself is recorded as always (mostly by the broker); this adds
/// where it was made. Pages outside a frame record nothing here.
/// </summary>
internal sealed partial class FramedAuditor(FrameHost host, ILogger<FramedAuditor> logger)
{
    /// <summary>Records <paramref name="action"/> (for example "reset the password of ann.example") when the page is framed.</summary>
    public void Record(EmbedStart? embed, ClaimsPrincipal? user, string action)
    {
        if (embed?.Framed != true)
        {
            return;
        }

        LogFramedChange(logger, user?.Identity?.Name ?? "someone", action, host.Origin ?? "a home portal not known yet");
    }

    /// <summary>
    /// The same for a form posted straight to an endpoint (no live page): recorded when the post came from a frame, with
    /// <paramref name="origin"/>, the host the form's page was checked against (carried by the form, protected), if known.
    /// </summary>
    public void Record(HttpContext context, string? origin, string? account, string action)
    {
        if (!FramePaths.IsNested(context.Request))
        {
            return;
        }

        LogFramedChange(logger, account ?? "someone", action, origin ?? "a home portal not known yet");
    }
    [LoggerMessage(EventId = 8028, Level = LogLevel.Information, Message = "{Account} made a sensitive change inside a home portal's frame: {Action}, in {Host}.")]
    private static partial void LogFramedChange(ILogger logger, string account, string action, string host);
}
