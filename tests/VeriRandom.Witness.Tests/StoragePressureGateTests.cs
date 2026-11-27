using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class StoragePressureGateTests
{
    [Fact]
    public void BytesCrossingThresholds_ProduceSlowThenHalt()
    {
        using var temp = new TempDirectory();
        var options = new ArchiveOptions
        {
            Enabled = true,
            SlowAtBytes = 100,
            HaltAtBytes = 200
        };
        var store = new StorageUsageStore(
            Path.Combine(temp.Path, "usage.json"),
            initialArchivedBytes: 0,
            NullLogger<StorageUsageStore>.Instance);
        var gate = new StoragePressureGate(
            Microsoft.Extensions.Options.Options.Create(options),
            store,
            NullLogger<StoragePressureGate>.Instance);

        Assert.Equal(StoragePressureLevel.Normal, gate.Evaluate());

        store.RecordArchive(100, 0, 0, 0);
        Assert.Equal(StoragePressureLevel.Slow, gate.Evaluate());

        store.RecordArchive(100, 0, 0, 0);
        Assert.Equal(StoragePressureLevel.Halt, gate.Evaluate());
    }

    [Fact]
    public void ClassAAllowance_ProducesSlowThenHalt()
    {
        using var temp = new TempDirectory();
        var options = new ArchiveOptions
        {
            Enabled = true,
            FreeClassALimit = 10,
            FreeClassBLimit = 10,
            SlowAtOperationRatio = 0.8
        };
        var store = new StorageUsageStore(
            Path.Combine(temp.Path, "usage.json"),
            initialArchivedBytes: 0,
            NullLogger<StorageUsageStore>.Instance);
        var gate = new StoragePressureGate(
            Microsoft.Extensions.Options.Options.Create(options),
            store,
            NullLogger<StoragePressureGate>.Instance);

        store.RecordArchive(0, 8, 0, 0);
        Assert.Equal(StoragePressureLevel.Slow, gate.Evaluate());

        store.RecordArchive(0, 2, 0, 0);
        Assert.Equal(StoragePressureLevel.Halt, gate.Evaluate());
    }

    [Fact]
    public async Task Halt_RejectsAttestationWith503()
    {
        using var temp = new TempDirectory();
        var options = new ArchiveOptions
        {
            Enabled = true,
            SlowAtBytes = 1,
            HaltAtBytes = 2
        };
        var store = new StorageUsageStore(
            Path.Combine(temp.Path, "usage.json"),
            initialArchivedBytes: 0,
            NullLogger<StorageUsageStore>.Instance);
        store.RecordArchive(2, 0, 0, 0);

        var gate = new StoragePressureGate(
            Microsoft.Extensions.Options.Options.Create(options),
            store,
            NullLogger<StoragePressureGate>.Instance);

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => gate.WaitAsync(CancellationToken.None));

        Assert.Equal("storage_exhausted", exception.Code);
        Assert.Equal(503, exception.StatusCode);
    }

    [Fact]
    public async Task Slow_ActuallyDelaysTheRequest()
    {
        using var temp = new TempDirectory();
        var options = new ArchiveOptions
        {
            Enabled = true,
            SlowAtBytes = 1,
            HaltAtBytes = 100,
            SlowDelaySeconds = 1
        };
        var store = new StorageUsageStore(
            Path.Combine(temp.Path, "usage.json"),
            initialArchivedBytes: 0,
            NullLogger<StorageUsageStore>.Instance);
        store.RecordArchive(1, 0, 0, 0);

        var gate = new StoragePressureGate(
            Microsoft.Extensions.Options.Options.Create(options),
            store,
            NullLogger<StoragePressureGate>.Instance);

        var stopwatch = Stopwatch.StartNew();
        await gate.WaitAsync(CancellationToken.None);
        stopwatch.Stop();

        Assert.True(stopwatch.Elapsed >= TimeSpan.FromMilliseconds(900));
    }
}
