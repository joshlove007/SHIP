namespace Ship.Broker.Core.Questions;

/// <summary>What happened when <see cref="IResponseStore.WriteAsync"/> stored answers.</summary>
public enum ResponseWriteOutcome
{
    Written,

    /// <summary>The directory said the caller may not write the attribute. Nothing was written.</summary>
    Denied,

    /// <summary>The store refused the value (for example the attribute doesn't exist in the schema). Nothing was written.</summary>
    Failed,
}
