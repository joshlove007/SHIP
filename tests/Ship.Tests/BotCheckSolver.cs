using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.BotCheck;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>Does what the browser's worker does, for tests that go through a form guarded by the bot check.</summary>
internal static class BotCheckSolver
{
    /// <summary>A challenge from the portal for <paramref name="client"/>, solved.</summary>
    public static async Task<BotCheckProof> SolveAsync(PortalWithBroker portal, BotCheckPurpose purpose, string? client)
    {
        var challenge = await portal.Factory.Services.GetRequiredService<BotCheckService>().IssueAsync(purpose, client, TestContext.Current.CancellationToken);
        return Solve(challenge ?? throw new InvalidOperationException("The bot check is off."));
    }

    public static BotCheckProof Solve(BotChallenge challenge) => new(challenge.Token, Counter(challenge).ToString(CultureInfo.InvariantCulture));

    public static ulong Counter(BotChallenge challenge)
    {
        var nonce = Convert.FromHexString(challenge.NonceHex);
        for (var counter = 0UL; ; counter++)
        {
            if (BotCheckService.Solves(nonce, counter, challenge.Difficulty))
            {
                return counter;
            }
        }
    }
}
