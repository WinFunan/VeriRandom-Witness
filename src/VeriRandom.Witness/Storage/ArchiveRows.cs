namespace VeriRandom.Witness.Storage;

public sealed record ArchiveProgress(long LastUpRowId, long LastOwnRowId, long ArchivedBytes);

public sealed record ArchiveBatchState(string BatchId, string Status, long UploadedBytes);

public sealed record ArchiveRows(
    IReadOnlyList<ArchivedUpProof> Up,
    IReadOnlyList<ArchivedOwnProof> Own,
    long LastUpRowId,
    long LastOwnRowId);

public sealed record ArchivedUpProof(
    long RowId,
    string ProofId,
    string ClientId,
    long? ChainIndex,
    string? ChainHash,
    string ProofHash,
    string Receipt,
    string ChainStatus,
    long HeadAfterIndex,
    string HeadAfterHash,
    int BreaksAfter,
    string AttestedAt);

public sealed record ArchivedOwnProof(
    long RowId,
    string ProofId,
    string ClientId,
    long? OwnIndex,
    string OwnHash,
    long UpChainIndex,
    string UpChainHash,
    string UpProofHash,
    long PulseIndex,
    long Sequence,
    string? TimestampToken,
    string Receipt,
    string ChainStatus,
    long HeadAfterIndex,
    string HeadAfterHash,
    int BreaksAfter,
    string AttestedAt);
