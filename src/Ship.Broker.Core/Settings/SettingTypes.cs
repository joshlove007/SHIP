using System.ComponentModel;

namespace Ship.Broker.Core.Settings;

/// <summary>How policy properties are shaped: plain values, lists, and nested groups of settings.</summary>
internal static class SettingTypes
{
    private static readonly HashSet<Type> ListShapes =
    [
        typeof(IReadOnlyList<>), typeof(IList<>), typeof(List<>), typeof(IEnumerable<>), typeof(ICollection<>), typeof(IReadOnlyCollection<>),
    ];

    /// <summary>The item type when <paramref name="type"/> is a list (but not text), otherwise null.</summary>
    public static Type? ListItemType(Type type)
    {
        if (type == typeof(string))
        {
            return null;
        }

        if (type.IsArray)
        {
            return type.GetElementType();
        }

        return type.IsGenericType && ListShapes.Contains(type.GetGenericTypeDefinition()) ? type.GetGenericArguments()[0] : null;
    }

    /// <summary>A class whose properties are settings of their own (not text, not a list, not something written as text).</summary>
    public static bool IsGroup(Type type) =>
        type.IsClass && !type.IsAbstract && type != typeof(string) && ListItemType(type) is null &&
        type.GetConstructor(Type.EmptyTypes) is not null && !TypeDescriptor.GetConverter(type).CanConvertFrom(typeof(string));

    /// <summary>A list of <paramref name="itemType"/> that can be assigned to a property of type <paramref name="listType"/>.</summary>
    public static object CreateList(Type listType, Type itemType, System.Collections.IList items)
    {
        var array = Array.CreateInstance(itemType, items.Count);
        items.CopyTo(array, 0);
        if (listType.IsAssignableFrom(array.GetType()))
        {
            return array;
        }

        var list = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(itemType))!;
        foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }
}
