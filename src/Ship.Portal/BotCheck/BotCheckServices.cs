namespace Ship.Portal.BotCheck;

internal static class BotCheckServices
{
    public const string ChallengePath = "/bot-check/challenge";

    public static void AddShipBotCheck(this WebApplicationBuilder builder, string dataPath)
    {
        builder.Services.AddSingleton<IBotCheckSettings, BrokerBotCheckSettings>();
        builder.Services.AddSingleton(services => new BotCheckKey(dataPath, services.GetRequiredService<ILogger<BotCheckKey>>()));
        builder.Services.AddSingleton<BotCheckTracker>();
        builder.Services.AddSingleton<BotCheckService>();
    }

    /// <summary>
    /// A fresh sign-in challenge, for a sign-in page whose challenge expired while it was open. Sign-in only: the other forms
    /// get theirs over their Blazor connection. Bound to the caller's address like every challenge.
    /// </summary>
    public static void MapShipBotCheck(this WebApplication app) =>
        app.MapGet(ChallengePath, async (HttpContext context, BotCheckService botCheck) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                return await botCheck.IssueAsync(BotCheckPurpose.SignIn, context.Connection.RemoteIpAddress?.ToString(), context.RequestAborted) is { } challenge
                    ? Results.Json(new { token = challenge.Token, nonce = challenge.NonceHex, difficulty = challenge.Difficulty, expires = challenge.ExpiresAt.ToUnixTimeMilliseconds() })
                    : Results.NotFound();
            }
            catch (BotCheckUnavailableException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
}
