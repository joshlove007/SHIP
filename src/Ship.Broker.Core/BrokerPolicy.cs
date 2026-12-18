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
/// replacing it, it skips an empty list, and it quietly ignores a plain value where a list belongs. So the binder handles
/// everything else, and every <see cref="IReadOnlyList{T}"/> the section mentions (of strings, or of objects such as
/// recovery profiles, whose own lists are read the same way) is then read again here.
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
        ReadLists(section, options);
    }

    private static void ReadLists(IConfigurationSection section, object options)
    {
        foreach (var setting in section.GetChildren())
        {
            var property = options.GetType().GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property is not { CanWrite: true })
            {
                continue;
            }

            if (property.PropertyType == typeof(IReadOnlyList<string>))
            {
                property.SetValue(options, ReadList(setting));
            }
            else if (property.PropertyType.IsGenericType && property.PropertyType.GetGenericTypeDefinition() == typeof(IReadOnlyList<>) &&
                     property.PropertyType.GetGenericArguments()[0] is { IsClass: true } itemType && itemType != typeof(string))
            {
                if (!string.IsNullOrEmpty(setting.Value))
                {
                    throw new InvalidOperationException($"{setting.Path} in {FileName} must be a list, for example [ {{ ... }}, {{ ... }} ].");
                }

                var items = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(itemType))!;
                foreach (var child in setting.GetChildren())
                {
                    var item = Activator.CreateInstance(itemType)!;
                    child.Bind(item);
                    ReadLists(child, item);
                    items.Add(item);
                }

                property.SetValue(options, items);
            }
        }
    }

    // A JSON array. An empty one is present with no children and an empty (or null) value.
    private static string[] ReadList(IConfigurationSection setting) =>
        string.IsNullOrEmpty(setting.Value)
            ? [.. setting.GetChildren().Select(item => item.Value).OfType<string>()]
            : throw new InvalidOperationException($"{setting.Path} in {FileName} must be a list, for example [ \"first\", \"second\" ].");
}
