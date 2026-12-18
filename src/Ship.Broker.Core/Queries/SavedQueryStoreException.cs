namespace Ship.Broker.Core.Queries;

/// <summary>The saved queries document can't be read or written (it's damaged, or the file can't be opened). Nothing is saved over it.</summary>
public sealed class SavedQueryStoreException : Exception
{
    public SavedQueryStoreException()
    {
    }

    public SavedQueryStoreException(string message)
        : base(message)
    {
    }

    public SavedQueryStoreException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
