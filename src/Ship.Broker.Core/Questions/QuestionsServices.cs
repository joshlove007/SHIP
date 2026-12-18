using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Questions;

internal static class QuestionsServices
{
    /// <summary>
    /// Security questions: setting them up, and checking them for recovery. The host registers an
    /// <see cref="IQuestionsDirectory"/> and, to keep answers working across restarts, an <see cref="IAnswerPepper"/>; it may
    /// add an <see cref="IResponseStore"/> for <see cref="ResponseStorage.BrokerFiles"/>.
    /// </summary>
    public static IServiceCollection AddQuestions(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<SecurityQuestionsPolicy>(policy, SecurityQuestionsPolicy.SectionName);
        services.TryAddSingleton<IAnswerPepper, EphemeralAnswerPepper>();
        services.AddSingleton<IResponseStore, DirectoryResponseStore>();
        services.AddSingleton<ResponseStores>();
        services.AddSingleton<QuestionsThrottle>();
        services.AddSingleton<SecurityQuestions>();
        services.AddSingleton<IBrokerOperation, QuestionsMineOperation>();
        services.AddSingleton<IBrokerOperation, QuestionsSaveOperation>();
        services.AddSingleton<ISettingsAction, AnswerPepperAction>();
        return services;
    }
}
