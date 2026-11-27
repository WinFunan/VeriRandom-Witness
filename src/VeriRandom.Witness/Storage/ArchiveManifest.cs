namespace VeriRandom.Witness.Storage;

public sealed class ArchiveManifest
{
    public string Format { get; init; } = "verirandom-witness-archive/v1";
    public string BatchId { get; init; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public string KeyId { get; init; } = string.Empty;
    public ArchiveRange Up { get; init; } = new();
    public ArchiveRange Own { get; init; } = new();
    public IReadOnlyList<ArchiveFile> Files { get; init; } = [];
}

public sealed class ArchiveRange
{
    public long FromRowId { get; init; }
    public long ToRowId { get; init; }
    public int Count { get; init; }
}

public sealed class ArchiveFile
{
    public string Kind { get; init; } = string.Empty;
    public string Key { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long Bytes { get; init; }
    public long RowIdFrom { get; init; }
    public long RowIdTo { get; init; }
    public int Count { get; init; }
}
