using Ship.Broker.Core;
using Ship.Broker.Core.Questions;

namespace Ship.Tests.Broker;

/// <summary>The broker's encrypted answer files (<see cref="ResponseStorage.BrokerFiles"/>), in memory.</summary>
internal sealed class FakeResponseFiles : IResponseStore
{
    public Dictionary<string, string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ResponseStorage Storage => ResponseStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.FromResult(Files.TryGetValue(account.Sid, out var value) ? value : null);

    public Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        if (value is null)
        {
            Files.Remove(account.Sid);
        }
        else
        {
            Files[account.Sid] = value;
        }

        return Task.FromResult(ResponseWriteOutcome.Written);
    }
}
