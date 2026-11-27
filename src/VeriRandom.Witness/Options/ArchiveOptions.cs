namespace VeriRandom.Witness.Options;

public sealed class ArchiveOptions
{
    public const string SectionName = "Archive";

    public bool Enabled { get; set; }

    /// <summary>Cloudflare R2 S3 endpoint, for example https://&lt;account-id&gt;.r2.cloudflarestorage.com.</summary>
    public string Endpoint { get; set; } = string.Empty;

    public string Bucket { get; set; } = string.Empty;

    public string Region { get; set; } = "auto";

    /// <summary>Empty derives the state file next to Witness:DatabasePath.</summary>
    public string UsagePath { get; set; } = string.Empty;

    /// <summary>4.5 GiB: the witness starts deliberately slowing attestation work.</summary>
    public long SlowAtBytes { get; set; } = 4_831_838_208;

    /// <summary>5 GiB: the witness stops accepting new attestations.</summary>
    public long HaltAtBytes { get; set; } = 5_368_709_120;

    public long FreeClassALimit { get; set; } = 1_000_000;
    public long FreeClassBLimit { get; set; } = 10_000_000;

    /// <summary>Fraction of the free operation allowance that triggers the slow mode.</summary>
    public double SlowAtOperationRatio { get; set; } = 0.8;

    public int SlowDelaySeconds { get; set; } = 30;

    public int IntervalMinutes { get; set; } = 60;

    /// <summary>Archive only after at least this much unarchived witness data has accumulated.</summary>
    public long TriggerBytes { get; set; } = 524_288_000;

    public int MaxBatchesPerRun { get; set; } = 100;

    public int RowsPerBatch { get; set; } = 5_000;

    public long ChunkBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>Seed for a bucket that already contains archives outside this service's state file.</summary>
    public long InitialArchivedBytes { get; set; }
}
