using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.Questions;

/// <summary>The directory calls for keeping security answers in an attribute on the user.</summary>
public interface IQuestionsDirectory
{
    /// <summary>Every value of <paramref name="attribute"/> on the user, as text. Reads with the broker's own rights.</summary>
    Task<IReadOnlyList<string>> ReadResponsesAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces <paramref name="attribute"/> on <paramref name="account"/> with <paramref name="value"/> (or removes it when
    /// null): as <paramref name="actingAs"/> through S4U with <see cref="WriteAs.User"/>, or with the broker's own rights.
    /// The caller decides what may be written; this only performs it.
    /// </summary>
    Task<DirectoryWriteOutcome> WriteResponsesAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken);
}
