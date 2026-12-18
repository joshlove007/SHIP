using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core;

/// <summary>
/// Reads sections of the broker policy (<c>C:\ProgramData\SHIP Broker\policy.json</c> on the DC) into policy classes.
/// Every policy class is bound the same way: settings left out keep the defaults the class sets, and a list in
/// policy.json always replaces the default list (<c>[]</c> means an empty list).
/// </summary>
/// <remarks>
/// The configuration binder alone gets lists wrong: it appends configured items to a non-empty default instead of
/// replacing it, and it skips an empty list. So the binder handles everything else, and every list the section mentions
/// (of text or of groups of settings, at any depth) is then read again here.
/// </remarks>
public static class BrokerPolicy
{
    public const string FileName = "policy.json";

    /// <summary>
    /// Registers <typeparamref name="TPolicy"/> as options, bound from the <paramref name="sectionName"/> section. Read it
    /// through <see cref="IOptionsMonitor{TOptions}.CurrentValue"/>: when the policy changes (saved in Settings, or
    /// policy.json edited by hand) the next read has the new values. A class marked
    /// <see cref="SettingsSectionAttribute"/> also becomes a page in the Settings area.
    /// </summary>
    public static IServiceCollection AddBrokerPolicy<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(
        this IServiceCollection services, IConfiguration policy, string sectionName)
        where TPolicy : class
    {
        ArgumentNullException.ThrowIfNull(policy);
        var section = policy.GetSection(sectionName);
        services.AddOptions<TPolicy>().Configure(options => Bind(section, options));
        services.AddSingleton<IOptionsChangeTokenSource<TPolicy>>(new ConfigurationChangeTokenSource<TPolicy>(Options.DefaultName, policy));
        services.AddSingleton(new BrokerPolicySection(typeof(TPolicy), sectionName));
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

    /// <summary>Binds <paramref name="section"/> onto <paramref name="options"/>. Throws, naming the setting, for values it can't use.</summary>
    internal static void Bind(IConfigurationSection section, object options)
    {
        // Throws for values it can't convert (for example "Enabled": "yes"), naming the setting.
        section.Bind(options);
        ReplaceLists(section, options);
    }

    private static void ReplaceLists(IConfigurationSection section, object target)
    {
        foreach (var setting in section.GetChildren())
        {
            var property = target.GetType().GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property is not { CanWrite: true } || property.GetIndexParameters().Length > 0)
            {
                continue;
            }

            if (SettingTypes.ListItemType(property.PropertyType) is { } itemType)
            {
                property.SetValue(target, ReadList(setting, property.PropertyType, itemType));
            }
            else if (SettingTypes.IsGroup(property.PropertyType) && property.GetValue(target) is { } nested)
            {
                ReplaceLists(setting, nested);
            }
        }
    }

    // A JSON array. [] is stored as "" with no children; a JSON null or {} has a null value and no children, and is refused,
    // since reading it as [] would mean "no restriction". An item of the wrong shape (a null, an object among text, text
    // among groups of settings) is refused rather than dropped, for the same reason: dropping it could turn a list that was
    // meant to narrow something (like AllowedOus) into an empty one.
    private static object ReadList(IConfigurationSection setting, Type listType, Type itemType)
    {
        var isGroup = SettingTypes.IsGroup(itemType);
        var children = setting.Value is null or "" ? setting.GetChildren().ToList() : null;
        if (children is null || (children.Count == 0 && setting.Value is null) || !children.All(child => isGroup ? child.Value is null && child.GetChildren().Any() : child.Value is not null))
        {
            throw new InvalidOperationException(itemType == typeof(string)
                ? $"{setting.Path} in {FileName} must be a list of text, for example [ \"first\", \"second\" ]."
                : isGroup
                    ? $"{setting.Path} in {FileName} must be a list of groups of settings, for example [ {{ ... }}, {{ ... }} ]."
                    : $"{setting.Path} in {FileName} must be a list of values, for example [ 1, 2 ].");
        }

        var items = new ArrayList();
        foreach (var child in children)
        {
            if (itemType == typeof(string))
            {
                items.Add(child.Value!);
            }
            else if (isGroup)
            {
                var item = Activator.CreateInstance(itemType)!;
                Bind(child, item);
                items.Add(item);
            }
            else
            {
                items.Add(child.Get(itemType)!);
            }
        }

        return SettingTypes.CreateList(listType, itemType, items);
    }
}