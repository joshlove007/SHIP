using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.PwmImport;

internal static class PwmImportServices
{
    /// <summary>Importing settings from PWM. It has no policy of its own: what it proposes is saved through Settings.</summary>
    public static IServiceCollection AddPwmImport(this IServiceCollection services)
    {
        services.AddSingleton<IBrokerOperation, PwmImportPreviewOperation>();
        return services;
    }
}
