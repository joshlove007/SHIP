using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Ship.Broker.Core;

/// <summary>
/// Reads sections of the broker policy (<c>C:\ProgramData\SHIP Broker\policy.json</c> on the DC) into policy classes.
/// Every policy class is bound the same way: settings left out keep the defaults the class sets, and a list in
/// policy.json always replaces the default list (<c>[]</c> means an empty list).
/// </summary>
/// <remarks>
/// The configuration binder alone gets lists wrong: it appends configured items to a non-empty default instead of
/// replacing it, and it skips an empty list. So the binder handles everything else, and every
/// <see cref="IReadOnlyList{T}"/> of strings that the section mentions is then read again here.
/// </remarks>
public static class BrokerPolicy
{
    public const string FileName = "policy.json";

    /// <summary>Registers <typeparamref name="TPolicy"/> as options, bound from the <paramref name="sectionName"/> section.</summary>
    public static IServiceCollection AddBrokerPolicy<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(
        this IServiceCollection services, IConfiguration policy, string sectionName)
        where TPolicy : class
    {
        ArgumentNullException.ThrowIfNull(policy);
        var section = policy.GetSection(sectionName);
        services.AddOptions<TPolicy>().Configure(options => Bind(section, options));
        return services;
    }

    /// <summary>Reads one section into a new <typeparamref name="TPolicy"/>, for code that runs outside the service.</summary>
    public static TPolicy Read<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(IConfiguration policy, string sectionName)
        where TPolicy : class, new()
    {
        ArgumentNullException.ThrowIfNull(policy);
        var options = new TPolicy();
        Bind(policy.GetSection(sectionName), options);
        return options;
    }

    private static void Bind<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(IConfigurationSection section, TPolicy options)
        where TPolicy : class
    {
        // Throws for values it can't convert (for example "Enabled": "yes"), naming the setting.
        section.Bind(options);
        foreach (var setting in section.GetChildren())
        {
            var property = typeof(TPolicy).GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property is { CanWrite: true } && property.PropertyType == typeof(IReadOnlyList<string>))
            {
                property.SetValue(options, ReadList(setting));
            }
        }
    }

    // A JSON array of text. An empty one is present with no children and an empty (or null) value. A null or an object
    // inside it is refused rather than dropped: dropping it could turn a list that was meant to narrow something (like
    // AllowedOus) into an empty one, which means "no restriction".
    private static string[] ReadList(IConfigurationSection setting)
    {
        // [] is stored as "" with no children. A JSON null or {} has a null value and no children: refuse those too, since
        // treating them as [] would mean "no restriction".
        var items = setting.Value is null or "" ? setting.GetChildren().ToList() : null;
        return items is not null && (items.Count > 0 || setting.Value == "") && items.All(item => item.Value is not null)
            ? [.. items.Select(item => item.Value!)]
            : throw new InvalidOperationException($"{setting.Path} in {FileName} must be a list of text, for example [ \"first\", \"second\" ].");
    }
}
