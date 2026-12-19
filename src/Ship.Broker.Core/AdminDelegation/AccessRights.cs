namespace Ship.Broker.Core.AdminDelegation;

/// <summary>The access rights of directory objects (ADS_RIGHTS_ENUM), with the names ADUC's Advanced Security Settings uses.</summary>
public static class AccessRights
{
    public const int CreateChild = 0x1;
    public const int DeleteChild = 0x2;
    public const int ListChildren = 0x4;
    public const int Self = 0x8;
    public const int ReadProperty = 0x10;
    public const int WriteProperty = 0x20;
    public const int DeleteTree = 0x40;
    public const int ListObject = 0x80;
    public const int ControlAccess = 0x100;
    public const int Delete = 0x10000;
    public const int ReadControl = 0x20000;
    public const int WriteDac = 0x40000;
    public const int WriteOwner = 0x80000;
    public const int Synchronize = 0x100000;
    public const int AccessSystemSecurity = 0x1000000;
    public const int GenericAll = 0x10000000;
    public const int GenericExecute = 0x20000000;
    public const int GenericWrite = 0x40000000;
    public const int GenericRead = unchecked((int)0x80000000);

    /// <summary>Everything a DACL can grant on a directory object: ADUC's Full control.</summary>
    public const int FullControl = 0xF01FF;

    /// <summary>ADUC's Read: list contents, read all properties, list object, read permissions.</summary>
    public const int Read = ListChildren | ReadProperty | ListObject | ReadControl;

    /// <summary>ADUC's Write: write all properties, all validated writes, read permissions.</summary>
    public const int Write = WriteProperty | Self | ReadControl;

    /// <summary>The rights a delegated entry may carry: no generic bits (they're spelled out), no auditing rights.</summary>
    public const int Delegable = FullControl;

    /// <summary>The generic rights spelled out as the directory maps them.</summary>
    public static int Map(int mask)
    {
        var mapped = mask & ~(GenericAll | GenericExecute | GenericWrite | GenericRead);
        if ((mask & GenericAll) != 0)
        {
            mapped |= FullControl;
        }

        if ((mask & GenericRead) != 0)
        {
            mapped |= Read;
        }

        if ((mask & GenericWrite) != 0)
        {
            mapped |= Write;
        }

        if ((mask & GenericExecute) != 0)
        {
            mapped |= ListChildren | ReadControl;
        }

        return mapped;
    }

    /// <summary>Each right on its own, in the order ADUC lists them, with its name when it isn't limited to an object type.</summary>
    public static IReadOnlyList<(int Right, string Name)> Named { get; } =
    [
        (ListChildren, "List contents"),
        (ReadProperty, "Read all properties"),
        (WriteProperty, "Write all properties"),
        (Delete, "Delete"),
        (DeleteTree, "Delete subtree"),
        (ReadControl, "Read permissions"),
        (WriteDac, "Modify permissions"),
        (WriteOwner, "Modify owner"),
        (Self, "All validated writes"),
        (ControlAccess, "All extended rights"),
        (CreateChild, "Create all child objects"),
        (DeleteChild, "Delete all child objects"),
        (ListObject, "List object"),
        (Synchronize, "Synchronize"),
        (AccessSystemSecurity, "Manage auditing"),
    ];

    /// <summary>
    /// What an entry allows or denies, in ADUC's words. Without an object type that's Full control, Read, Write or the general
    /// rights; with one, the rights are named after it ("Read and write pwdLastSet", "Create user objects", "Reset Password").
    /// </summary>
    public static IReadOnlyList<string> Describe(int mask, Guid? objectType, AccessNameCatalog names)
    {
        ArgumentNullException.ThrowIfNull(names);
        var mapped = Map(mask);
        var rights = new List<string>();
        if (objectType is { } type)
        {
            var property = names.PropertyName(type);
            if ((mapped & (ReadProperty | WriteProperty)) == (ReadProperty | WriteProperty))
            {
                rights.Add($"Read and write {property}");
            }
            else if ((mapped & ReadProperty) != 0)
            {
                rights.Add($"Read {property}");
            }
            else if ((mapped & WriteProperty) != 0)
            {
                rights.Add($"Write {property}");
            }

            if ((mapped & CreateChild) != 0)
            {
                rights.Add($"Create {names.Name(type)} objects");
            }

            if ((mapped & DeleteChild) != 0)
            {
                rights.Add($"Delete {names.Name(type)} objects");
            }

            if ((mapped & ControlAccess) != 0)
            {
                // On a confidential attribute (LAPS, BitLocker) the extended right is what lets its value be read.
                rights.Add(names.Attribute(type) is { } attribute ? $"Read confidential {attribute.Name}" : names.RightDisplayName(type));
            }

            if ((mapped & Self) != 0)
            {
                rights.Add(ValidatedWrite(names.RightDisplayName(type)));
            }
            mapped &= ~(ReadProperty | WriteProperty | CreateChild | DeleteChild | ControlAccess | Self);
        }
        else if ((mapped & FullControl) == FullControl)
        {
            rights.Add("Full control");
            mapped &= ~FullControl;
        }
        else
        {
            if ((mapped & Read) == Read)
            {
                rights.Add("Read");
                mapped &= ~(Read & ~ReadControl);
            }

            if ((mapped & Write) == Write)
            {
                rights.Add("Write");
                mapped &= ~(Write & ~ReadControl);
            }

            if (rights.Count > 0)
            {
                mapped &= ~ReadControl;
            }
        }

        rights.AddRange(Named.Where(right => (mapped & right.Right) != 0).Select(right => right.Name));
        var unknown = mapped & ~Named.Aggregate(0, (all, right) => all | right.Right);
        if (unknown != 0)
        {
            rights.Add($"Special (0x{unknown:X})");
        }

        return rights.Count == 0 ? ["No rights"] : rights;
    }

    /// <summary>A validated write's name the way ADUC shows it ("Validated write to DNS host name").</summary>
    public static string ValidatedWrite(string displayName)
    {
        ArgumentNullException.ThrowIfNull(displayName);
        return displayName.StartsWith("Validated write", StringComparison.OrdinalIgnoreCase) ? displayName : $"Validated write to {displayName}";
    }

    /// <summary>Which objects an entry applies to, in ADUC's words.</summary>
    public static string AppliesTo(byte flags, Guid? inheritedObjectType, AccessNameCatalog names)
    {
        ArgumentNullException.ThrowIfNull(names);
        var children = (flags & AccessEntry.ContainerInherit) != 0;
        var inheritOnly = (flags & AccessEntry.InheritOnly) != 0;
        var oneLevel = (flags & AccessEntry.NoPropagateInherit) != 0;
        if (!children)
        {
            return inheritOnly ? "No objects (inherit-only without inheritance)" : "This object only";
        }

        if (inheritedObjectType is { } type)
        {
            var name = names.Name(type);
            return (inheritOnly, oneLevel) switch
            {
                (true, true) => $"Child {name} objects only",
                (true, false) => $"Descendant {name} objects",
                (false, true) => $"This object and child {name} objects",
                (false, false) => $"This object and descendant {name} objects",
            };
        }

        return (inheritOnly, oneLevel) switch
        {
            (true, true) => "Child objects only",
            (true, false) => "All descendant objects",
            (false, true) => "This object and child objects",
            (false, false) => "This object and all descendant objects",
        };
    }
}
