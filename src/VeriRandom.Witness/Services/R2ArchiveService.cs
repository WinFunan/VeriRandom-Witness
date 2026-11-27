using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Amazon.Runtime;
using Amazon.S3;
using Amazon.S3.Model;
using Microsoft.Extensions.Options;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

/// <summary>
///     Periodically exports new witness rows to Cloudflare R2 as compressed JSONL chunks.
///     The manifest and its detached signature are uploaded after the data chunks; only a
///     fully verified batch advances LastUpRowId/LastOwnRowId. The service pauses itself
///     when the pressure gate leaves Normal, so it cannot race the bucket into a hard limit.
/// </summary>
public sealed class R2ArchiveService(
    IOptions<ArchiveOptions> options,
    WitnessStore store,
    StorageUsageStore usage,
    ISigningKeyProvider keyProvider,
    IStoragePressureGate pressureGate,
    ILogger<R2ArchiveService> logger) : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = WitnessJson.Options;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var settings = options.Value;
        if (!settings.Enabled)
        {
            logger.LogInformation("R2 archive is disabled (Archive:Enabled=false).");
            return;
        }

        var accessKey = Environment.GetEnvironmentVariable("R2_ACCESS_KEY_ID");
        var secretKey = Environment.GetEnvironmentVariable("R2_SECRET_ACCESS_KEY");
        if (string.IsNullOrWhiteSpace(settings.Endpoint)
            || string.IsNullOrWhiteSpace(settings.Bucket)
            || string.IsNullOrWhiteSpace(accessKey)
            || string.IsNullOrWhiteSpace(secretKey))
        {
            logger.LogError(
                "R2 archive is enabled but Endpoint/Bucket or R2_ACCESS_KEY_ID/R2_SECRET_ACCESS_KEY is missing; archive worker will not run.");
            return;
        }

        using var client = new AmazonS3Client(
            new BasicAWSCredentials(accessKey, secretKey),
            new AmazonS3Config
            {
                ServiceURL = settings.Endpoint,
                AuthenticationRegion = string.IsNullOrWhiteSpace(settings.Region) ? "auto" : settings.Region,
                ForcePathStyle = true,
                UseHttp = false
            });

        var startupProgress = await store.GetArchiveProgressAsync(stoppingToken).ConfigureAwait(false);
        usage.SyncArchiveState(
            startupProgress.ArchivedBytes,
            startupProgress.LastUpRowId,
            startupProgress.LastOwnRowId);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (pressureGate.Evaluate() == StoragePressureLevel.Normal)
                {
                    var progress = await store.GetArchiveProgressAsync(stoppingToken).ConfigureAwait(false);
                    var unarchivedBytes = await store.GetUnarchivedBytesAsync(
                            progress.LastUpRowId,
                            progress.LastOwnRowId,
                            stoppingToken)
                        .ConfigureAwait(false);

                    if (unarchivedBytes >= settings.TriggerBytes)
                    {
                        for (var batch = 0; batch < Math.Max(1, settings.MaxBatchesPerRun); batch++)
                        {
                            if (!await ArchiveOnceAsync(client, settings, stoppingToken).ConfigureAwait(false))
                                break;
                            if (pressureGate.Evaluate() != StoragePressureLevel.Normal)
                                break;
                        }
                    }
                    else
                    {
                        logger.LogDebug(
                            "R2 archive waiting for the trigger threshold. UnarchivedBytes={UnarchivedBytes}, TriggerBytes={TriggerBytes}",
                            unarchivedBytes,
                            settings.TriggerBytes);
                    }
                }
                else
                {
                    logger.LogWarning("R2 archive paused because storage pressure is not normal.");
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "R2 archive batch failed; it will be retried on the next interval.");
            }

            try
            {
                await Task.Delay(
                        TimeSpan.FromMinutes(Math.Max(1, settings.IntervalMinutes)),
                        stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private async Task<bool> ArchiveOnceAsync(
        IAmazonS3 client,
        ArchiveOptions settings,
        CancellationToken cancellationToken)
    {
        var progress = await store.GetArchiveProgressAsync(cancellationToken).ConfigureAwait(false);
        var rows = await store.ReadArchiveRowsAsync(
                progress.LastUpRowId,
                progress.LastOwnRowId,
                Math.Clamp(settings.RowsPerBatch, 1, 10_000),
                cancellationToken)
            .ConfigureAwait(false);

        if (rows.Up.Count == 0 && rows.Own.Count == 0)
            return false;

        var now = DateTimeOffset.UtcNow;
        var batchId = CreateBatchId(progress);
        var prefix = $"batches/{batchId}";
        var manifestKey = $"{prefix}/manifest.json";

        var batch = await store.BeginArchiveBatchAsync(
                batchId,
                progress.LastUpRowId,
                rows.LastUpRowId,
                progress.LastOwnRowId,
                rows.LastOwnRowId,
                manifestKey,
                cancellationToken)
            .ConfigureAwait(false);

        if (string.Equals(batch.Status, "committed", StringComparison.Ordinal))
        {
            var committedProgress = await store.GetArchiveProgressAsync(cancellationToken).ConfigureAwait(false);
            usage.SyncArchiveState(
                committedProgress.ArchivedBytes,
                committedProgress.LastUpRowId,
                committedProgress.LastOwnRowId);
            return false;
        }

        var files = new List<ArchiveFile>();
        long uploadedBytes = 0;
        var classAOperations = 0;

        foreach (var chunk in BuildChunks(rows.Up, row => row.RowId, settings.ChunkBytes, "up"))
        {
            EnsureClassABudget(settings);
            var key = $"{prefix}/{chunk.Kind}-{files.Count(file => file.Kind == chunk.Kind) + 1:D4}.jsonl.gz";
            await UploadAsync(client, settings, key, chunk.Data, "application/gzip", cancellationToken)
                .ConfigureAwait(false);
            usage.RecordClassA(1);

            classAOperations++;
            uploadedBytes += chunk.Data.Length;
            files.Add(new ArchiveFile
            {
                Kind = chunk.Kind,
                Key = key,
                Sha256 = chunk.Sha256,
                Bytes = chunk.Data.Length,
                RowIdFrom = chunk.RowIdFrom,
                RowIdTo = chunk.RowIdTo,
                Count = chunk.Count
            });
        }

        foreach (var chunk in BuildChunks(rows.Own, row => row.RowId, settings.ChunkBytes, "own"))
        {
            EnsureClassABudget(settings);
            var key = $"{prefix}/{chunk.Kind}-{files.Count(file => file.Kind == chunk.Kind) + 1:D4}.jsonl.gz";
            await UploadAsync(client, settings, key, chunk.Data, "application/gzip", cancellationToken)
                .ConfigureAwait(false);
            usage.RecordClassA(1);

            classAOperations++;
            uploadedBytes += chunk.Data.Length;
            files.Add(new ArchiveFile
            {
                Kind = chunk.Kind,
                Key = key,
                Sha256 = chunk.Sha256,
                Bytes = chunk.Data.Length,
                RowIdFrom = chunk.RowIdFrom,
                RowIdTo = chunk.RowIdTo,
                Count = chunk.Count
            });
        }

        var manifest = new ArchiveManifest
        {
            BatchId = batchId,
            CreatedAtUtc = now,
            KeyId = keyProvider.KeyId,
            Up = new ArchiveRange
            {
                FromRowId = rows.Up.Count == 0 ? progress.LastUpRowId : rows.Up[0].RowId,
                ToRowId = rows.LastUpRowId,
                Count = rows.Up.Count
            },
            Own = new ArchiveRange
            {
                FromRowId = rows.Own.Count == 0 ? progress.LastOwnRowId : rows.Own[0].RowId,
                ToRowId = rows.LastOwnRowId,
                Count = rows.Own.Count
            },
            Files = files
        };

        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        var manifestSignature = keyProvider.Sign(manifestBytes);

        EnsureClassABudget(settings);
        await UploadAsync(
                client,
                settings,
                manifestKey,
                manifestBytes,
                "application/json",
                cancellationToken)
            .ConfigureAwait(false);
        usage.RecordClassA(1);
        classAOperations++;
        uploadedBytes += manifestBytes.Length;

        EnsureClassABudget(settings);
        await UploadAsync(
                client,
                settings,
                $"{prefix}/manifest.sig",
                manifestSignature,
                "application/octet-stream",
                cancellationToken)
            .ConfigureAwait(false);
        usage.RecordClassA(1);
        classAOperations++;
        uploadedBytes += manifestSignature.Length;

        // The manifest is the commit marker. Read it back before deleting anything,
        // so a truncated or rejected upload leaves the local rows untouched.
        await VerifyObjectAsync(client, settings, manifestKey, manifestBytes, cancellationToken)
            .ConfigureAwait(false);
        usage.RecordClassB(1);

        var committed = await store.CommitArchiveBatchAsync(
                batchId,
                rows.LastUpRowId,
                rows.LastOwnRowId,
                uploadedBytes,
                cancellationToken)
            .ConfigureAwait(false);
        usage.SyncArchiveState(committed.ArchivedBytes, committed.LastUpRowId, committed.LastOwnRowId);

        logger.LogInformation(
            "Archived and committed witness rows to R2. BatchId={BatchId}, UpRows={UpRows}, OwnRows={OwnRows}, Files={Files}, Bytes={Bytes}, ClassAOps={ClassAOps}",
            batchId,
            rows.Up.Count,
            rows.Own.Count,
            files.Count,
            uploadedBytes,
            classAOperations);

        return true;
    }

    private static async Task VerifyObjectAsync(
        IAmazonS3 client,
        ArchiveOptions settings,
        string key,
        byte[] expected,
        CancellationToken cancellationToken)
    {
        using var response = await client.GetObjectAsync(
                new GetObjectRequest
                {
                    BucketName = settings.Bucket,
                    Key = key
                },
                cancellationToken)
            .ConfigureAwait(false);

        await using var buffer = new MemoryStream();
        await response.ResponseStream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        var actual = buffer.ToArray();
        var expectedHash = Convert.ToHexString(SHA256.HashData(expected)).ToLowerInvariant();
        var actualHash = Convert.ToHexString(SHA256.HashData(actual)).ToLowerInvariant();
        if (!string.Equals(expectedHash, actualHash, StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                $"R2 manifest verification failed for '{key}': expected {expectedHash}, got {actualHash}.");
        }
    }

    private void EnsureClassABudget(ArchiveOptions settings)
    {
        if (usage.GetSnapshot().ClassA + 1 > settings.FreeClassALimit)
        {
            throw new InvalidOperationException(
                "R2 Class A allowance is exhausted; archive worker stopped before the next upload.");
        }
    }

    private static async Task UploadAsync(
        IAmazonS3 client,
        ArchiveOptions settings,
        string key,
        byte[] data,
        string contentType,
        CancellationToken cancellationToken)
    {
        using var stream = new MemoryStream(data, writable: false);
        var request = new PutObjectRequest
        {
            BucketName = settings.Bucket,
            Key = key,
            InputStream = stream,
            ContentType = contentType
        };
        await client.PutObjectAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private static List<ArchiveChunk> BuildChunks<T>(
        IReadOnlyList<T> rows,
        Func<T, long> rowId,
        long maxBytes,
        string kind)
    {
        var chunks = new List<ArchiveChunk>();
        if (rows.Count == 0)
            return chunks;

        var limit = Math.Max(1024 * 1024, maxBytes);
        var buffer = new List<T>();
        long bufferBytes = 0;

        foreach (var row in rows)
        {
            var line = JsonSerializer.SerializeToUtf8Bytes(row, JsonOptions);
            var lineBytes = line.Length + 1L;
            if (buffer.Count > 0 && bufferBytes + lineBytes > limit)
            {
                chunks.Add(BuildChunk(buffer, rowId, kind));
                buffer.Clear();
                bufferBytes = 0;
            }

            buffer.Add(row);
            bufferBytes += lineBytes;
        }

        if (buffer.Count > 0)
            chunks.Add(BuildChunk(buffer, rowId, kind));

        return chunks;
    }

    private static ArchiveChunk BuildChunk<T>(IReadOnlyList<T> rows, Func<T, long> rowId, string kind)
    {
        using var raw = new MemoryStream();
        foreach (var row in rows)
        {
            var line = JsonSerializer.SerializeToUtf8Bytes(row, JsonOptions);
            raw.Write(line);
            raw.WriteByte((byte)'\n');
        }

        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            raw.Position = 0;
            raw.CopyTo(gzip);
        }

        var data = compressed.ToArray();
        return new ArchiveChunk(
            kind,
            data,
            Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(),
            rows.Count,
            rowId(rows[0]),
            rowId(rows[^1]));
    }

    private static string CreateBatchId(ArchiveProgress progress) =>
        $"up-{progress.LastUpRowId}_own-{progress.LastOwnRowId}";

    private sealed record ArchiveChunk(
        string Kind,
        byte[] Data,
        string Sha256,
        int Count,
        long RowIdFrom,
        long RowIdTo);
}
