using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.People;

internal static class PeopleServices
{
    /// <summary>People search. The host registers an <see cref="IPeopleDirectory"/>.</summary>
    public static IServiceCollection AddPeople(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PeoplePolicy>(policy, PeoplePolicy.SectionName);
        // The binder adds configured items to a default list of objects instead of replacing it, so read those again.
        var section = policy.GetSection(PeoplePolicy.SectionName);
        services.Configure<PeoplePolicy>(options =>
        {
            options.ResultFields = ReadFields(section, nameof(PeoplePolicy.ResultFields)) ?? options.ResultFields;
            options.DetailFields = ReadFields(section, nameof(PeoplePolicy.DetailFields)) ?? options.DetailFields;
        });
        services.AddSingleton<PeopleGate>();
        services.AddSingleton<IBrokerOperation, PeopleOptionsOperation>();
        services.AddSingleton<IBrokerOperation, PeopleSearchOperation>();
        services.AddSingleton<IBrokerOperation, PeopleGetOperation>();
        services.AddSingleton<IBrokerOperation, PeoplePhotoOperation>();
        return services;
    }

    // Null when the section doesn't mention the list; [] for an empty JSON array.
    private static PeopleField[]? ReadFields(IConfigurationSection section, string name)
    {
        var setting = section.GetChildren().FirstOrDefault(child => string.Equals(child.Key, name, StringComparison.OrdinalIgnoreCase));
        if (setting is null)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(setting.Value))
        {
            throw new InvalidOperationException($"{setting.Path} in {BrokerPolicy.FileName} must be a list, for example [ {{ \"Attribute\": \"title\", \"Label\": \"Job title\" }} ].");
        }

        return [.. setting.GetChildren().Select(item => item.Get<PeopleField>() ?? new PeopleField())];
    }
}
