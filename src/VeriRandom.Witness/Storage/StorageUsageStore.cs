using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Options;
using VeriRandom.Witness.Options;

namespace VeriRandom.Witness.Storage;

public sealed record StorageUsageSnapshot(
    string Month,
    long ClassA,
    long ClassB,
    long ArchivedBytes,
    long LastUpRowId,
    long LastOwnRowId,
    DateTimeOffset UpdatedAtUtc);

/// <summary>
///     Local accounting for the R2 archive. Cloudflare does not expose bucket bytes as a
///     cheap per-request S3 call, so the archive service records what it uploaded and the
///     pressure gate uses that state. Set Archive:InitialArchivedBytes when attaching an
///     existing bucket.
/// </summary>
public sealed class StorageUsageStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private readonly object _gate = new();
    private readonly string _path;
    private readonly long _initialArchivedBytes;
    private readonly ILogger<StorageUsageStore> _logger;
    private StorageUsageState _state;

    public StorageUsageStore(
        IOptions<ArchiveOptions> archiveOptions,
        IOptions<WitnessOptions> witnessOptions,
        IWebHostEnvironment environment,
        ILogger<StorageUsageStore> logger)
        : this(
            ResolvePath(archiveOptions.Value, witnessOptions.Value, environment.ContentRootPath),
            archiveOptions.Value.InitialArchivedBytes,
            logger)
    {
    }

    /// <summary>Test/constructor injection convenience.</summary>
    public StorageUsageStore(string path, long initialArchivedBytes, ILogger<StorageUsageStore> logger)
    {
        _path = Path.GetFullPath(path);
        _initialArchivedBytes = initialArchivedBytes;
        _logger = logger;
        _state = Load();
        EnsureMonthLocked();
    }

    public StorageUsageSnapshot GetSnapshot()
    {
        lock (_gate)
        {
            EnsureMonthLocked();
            return new StorageUsageSnapshot(
                _state.Month,
                _state.ClassA,
                _state.ClassB,
                _state.ArchivedBytes,
                _state.LastUpRowId,
                _state.LastOwnRowId,
                _state.UpdatedAtUtc);
        }
    }

    public void RecordArchive(long archivedBytes, int classAOperations, long lastUpRowId, long lastOwnRowId)
    {
        lock (_gate)
        {
            EnsureMonthLocked();
            _state.ClassA += Math.Max(0, classAOperations);
            _state.ArchivedBytes += Math.Max(0, archivedBytes);
            _state.LastUpRowId = Math.Max(_state.LastUpRowId, lastUpRowId);
            _state.LastOwnRowId = Math.Max(_state.LastOwnRowId, lastOwnRowId);
            _state.UpdatedAtUtc = DateTimeOffset.UtcNow;
            SaveLocked();
        }
    }

    /// <summary>Count operations as they happen, even if a later upload fails.</summary>
    public void RecordClassA(int operations)
    {
        if (operations <= 0)
            return;

        lock (_gate)
        {
            EnsureMonthLocked();
            _state.ClassA += operations;
            _state.UpdatedAtUtc = DateTimeOffset.UtcNow;
            SaveLocked();
        }
    }

    /// <summary>Reconcile the in-memory counters with the atomic archive_state row in SQLite.</summary>
    public void SyncArchiveState(long archivedBytes, long lastUpRowId, long lastOwnRowId)
    {
        lock (_gate)
        {
            EnsureMonthLocked();
            _state.ArchivedBytes = Math.Max(_state.ArchivedBytes, archivedBytes);
            _state.LastUpRowId = Math.Max(_state.LastUpRowId, lastUpRowId);
            _state.LastOwnRowId = Math.Max(_state.LastOwnRowId, lastOwnRowId);
            _state.UpdatedAtUtc = DateTimeOffset.UtcNow;
            SaveLocked();
        }
    }

    public void RecordClassB(int operations)
    {
        if (operations <= 0)
            return;

        lock (_gate)
        {
            EnsureMonthLocked();
            _state.ClassB += operations;
            _state.UpdatedAtUtc = DateTimeOffset.UtcNow;
            SaveLocked();
        }
    }

    private void EnsureMonthLocked()
    {
        var month = DateTime.UtcNow.ToString("yyyy-MM", CultureInfo.InvariantCulture);
        if (string.Equals(_state.Month, month, StringComparison.Ordinal))
            return;

        _state.Month = month;
        _state.ClassA = 0;
        _state.ClassB = 0;
        _state.UpdatedAtUtc = DateTimeOffset.UtcNow;
        SaveLocked();
    }

    private StorageUsageState Load()
    {
        if (!File.Exists(_path))
        {
            return new StorageUsageState
            {
                Month = DateTime.UtcNow.ToString("yyyy-MM", CultureInfo.InvariantCulture),
                ArchivedBytes = Math.Max(0, _initialArchivedBytes),
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
        }

        try
        {
            var loaded = JsonSerializer.Deserialize<StorageUsageState>(File.ReadAllText(_path), JsonOptions);
            if (loaded is not null)
                return loaded;
        }
        catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
        {
            _logger.LogWarning(exception, "Storage usage state could not be read; starting from the configured baseline.");
        }

        return new StorageUsageState
        {
            Month = DateTime.UtcNow.ToString("yyyy-MM", CultureInfo.InvariantCulture),
            ArchivedBytes = Math.Max(0, _initialArchivedBytes),
            UpdatedAtUtc = DateTimeOffset.UtcNow
        };
    }

    private void SaveLocked()
    {
        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            var temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(_state, JsonOptions));
            File.Move(temporary, _path, true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Accounting must never make an attestation fail. The in-memory state remains valid
            // for this process, and a later successful write catches the file back up.
            _logger.LogWarning(exception, "Storage usage state could not be persisted.");
        }
    }

    private static string ResolvePath(ArchiveOptions archive, WitnessOptions witness, string contentRoot)
    {
        if (!string.IsNullOrWhiteSpace(archive.UsagePath))
        {
            return Path.GetFullPath(Path.IsPathRooted(archive.UsagePath)
                ? archive.UsagePath
                : Path.Combine(contentRoot, archive.UsagePath));
        }

        var databasePath = Path.IsPathRooted(witness.DatabasePath)
            ? witness.DatabasePath
            : Path.Combine(contentRoot, witness.DatabasePath);
        var directory = Path.GetDirectoryName(Path.GetFullPath(databasePath))
                        ?? contentRoot;
        return Path.Combine(directory, "storage-usage.json");
    }

    private sealed class StorageUsageState
    {
        public string Month { get; set; } = string.Empty;
        public long ClassA { get; set; }
        public long ClassB { get; set; }
        public long ArchivedBytes { get; set; }
        public long LastUpRowId { get; set; }
        public long LastOwnRowId { get; set; }
        public DateTimeOffset UpdatedAtUtc { get; set; }
    }
}
