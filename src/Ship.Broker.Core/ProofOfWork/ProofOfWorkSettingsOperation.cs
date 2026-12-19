using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.ProofOfWork;

/// <summary><see cref="ProofOfWorkOperations.GetSettings"/>: tells the portal when and how hard to check browsers.</summary>
public sealed class ProofOfWorkSettingsOperation(IOptionsMonitor<ProofOfWorkPolicy> policy) : IBrokerOperation
{
    public string Name => ProofOfWorkOperations.GetSettings;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        // Asked before every anonymous form: a section that can't be used means the defaults (the check on), never "off",
        // and never stops sign-in.
        var settings = policy.CurrentOrNull() ?? new ProofOfWorkPolicy();
        return Task.FromResult(BrokerResponse.Ok(
            request.Id, new ProofOfWorkSettings(settings.Enabled, settings.BaseDifficulty, settings.MaxDifficulty, settings.SignInAfterFailures)));
    }
}
