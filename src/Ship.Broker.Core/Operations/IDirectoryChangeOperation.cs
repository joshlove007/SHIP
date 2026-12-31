namespace Ship.Broker.Core.Operations;

/// <summary>
/// An operation that changes users or groups in the directory, so the router expires the directory feed's cached read after it
/// (docs/directory-feed.md). Every <see cref="IDirectoryWriteOperation"/> is one; the others are a person's own changes, which
/// don't take the write lock.
/// </summary>
public interface IDirectoryChangeOperation : IBrokerOperation;
