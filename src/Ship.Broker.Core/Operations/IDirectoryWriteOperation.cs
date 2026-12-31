namespace Ship.Broker.Core.Operations;

/// <summary>
/// An operation that changes the directory (or the policy that decides what admins may change). The router runs it while
/// holding the <see cref="DirectoryWriteLock"/>, so everything it reads to decide is read under the lock too.
/// </summary>
public interface IDirectoryWriteOperation : IDirectoryChangeOperation;
