using Microsoft.Extensions.Options;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Endpoints;

public static class StorageEndpoint
{
    public static IResult Handle(
        StorageUsageStore usage,
        IStoragePressureGate pressureGate,
        IOptions<ArchiveOptions> options)
    {
        var settings = options.Value;
        var snapshot = usage.GetSnapshot();
        var level = pressureGate.Evaluate();

        return Results.Ok(new
        {
            enabled = settings.Enabled,
            level = level.ToString().ToLowerInvariant(),
            month = snapshot.Month,
            archivedBytes = snapshot.ArchivedBytes,
            slowAtBytes = settings.SlowAtBytes,
            haltAtBytes = settings.HaltAtBytes,
            classA = snapshot.ClassA,
            classALimit = settings.FreeClassALimit,
            classB = snapshot.ClassB,
            classBLimit = settings.FreeClassBLimit,
            slowAtOperationRatio = settings.SlowAtOperationRatio,
            lastUpRowId = snapshot.LastUpRowId,
            lastOwnRowId = snapshot.LastOwnRowId,
            updatedAtUtc = snapshot.UpdatedAtUtc
        });
    }
}
