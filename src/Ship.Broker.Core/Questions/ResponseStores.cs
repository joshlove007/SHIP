using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Questions;

/// <summary>The <see cref="IResponseStore"/> the policy currently names.</summary>
public sealed class ResponseStores(IEnumerable<IResponseStore> stores, IOptionsMonitor<SecurityQuestionsPolicy> policy)
{
    public IResponseStore Current
    {
        get
        {
            var storage = policy.CurrentValue.Storage;
            return stores.LastOrDefault(store => store.Storage == storage)
                ?? throw new InvalidOperationException($"{SecurityQuestionsPolicy.SectionName}:Storage {storage} isn't available on this broker.");
        }
    }
}
