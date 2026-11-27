using Microsoft.Extensions.Options;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

public enum StoragePressureLevel
{
    Normal,
    Slow,
    Halt
}

public interface IStoragePressureGate
{
    StoragePressureLevel Evaluate();

    Task WaitAsync(CancellationToken cancellationToken);
}

/// <summary>
///     Applies the operator's R2 safety policy: slow attestation work as the bucket or
///     operation allowance approaches its limit, then reject new attestations before the
///     service can run the account into a hard provider limit.
/// </summary>
public sealed class StoragePressureGate(
    IOptions<ArchiveOptions> options,
    StorageUsageStore usage,
    ILogger<StoragePressureGate> logger) : IStoragePressureGate
{
    public StoragePressureLevel Evaluate()
    {
        var settings = options.Value;
        if (!settings.Enabled)
            return StoragePressureLevel.Normal;

        var snapshot = usage.GetSnapshot();

        if (snapshot.ArchivedBytes >= settings.HaltAtBytes
            || snapshot.ClassA >= settings.FreeClassALimit
            || snapshot.ClassB >= settings.FreeClassBLimit)
        {
            return StoragePressureLevel.Halt;
        }

        var slowRatio = Math.Clamp(settings.SlowAtOperationRatio, 0.01, 1.0);
        if (snapshot.ArchivedBytes >= settings.SlowAtBytes
            || snapshot.ClassA >= (long)(settings.FreeClassALimit * slowRatio)
            || snapshot.ClassB >= (long)(settings.FreeClassBLimit * slowRatio))
        {
            return StoragePressureLevel.Slow;
        }

        return StoragePressureLevel.Normal;
    }

    public async Task WaitAsync(CancellationToken cancellationToken)
    {
        var level = Evaluate();
        if (level == StoragePressureLevel.Halt)
        {
            throw new WitnessValidationException(
                "storage_exhausted",
                "The witness archive is full or the R2 operation allowance is exhausted; new attestations are temporarily disabled.",
                503);
        }

        if (level == StoragePressureLevel.Slow)
        {
            var delay = TimeSpan.FromSeconds(Math.Max(1, options.Value.SlowDelaySeconds));
            logger.LogWarning(
                "Storage pressure is high; delaying attestation for {DelaySeconds}s to protect the R2 allowance.",
                delay.TotalSeconds);
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
    }
}

public sealed class NoopStoragePressureGate : IStoragePressureGate
{
    public static readonly NoopStoragePressureGate Instance = new();

    private NoopStoragePressureGate()
    {
    }

    public StoragePressureLevel Evaluate() => StoragePressureLevel.Normal;

    public Task WaitAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
