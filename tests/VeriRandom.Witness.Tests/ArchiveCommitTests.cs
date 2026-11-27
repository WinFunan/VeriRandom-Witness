using Microsoft.Extensions.Logging.Abstractions;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class ArchiveCommitTests
{
    [Fact]
    public async Task Commit_DeletesRowsAndAdvancesRetainedFloorAtomically()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(
            Path.Combine(temp.Path, "witness.db"),
            NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var upService = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var ownService = new OwnProofAttestationService(store, key, NullLogger<OwnProofAttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var up = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await upService.AttestAsync(clientId, up, CancellationToken.None);
        var own = TestProofs.CreateOwn(up, ownIndex: 1, previousHash: string.Empty);
        await ownService.AttestAsync(clientId, own, CancellationToken.None);

        var before = await store.ReadArchiveRowsAsync(0, 0, 100, CancellationToken.None);
        Assert.Single(before.Up);
        Assert.Single(before.Own);

        var unarchivedBefore = await store.GetUnarchivedBytesAsync(0, 0, CancellationToken.None);
        Assert.True(unarchivedBefore > 0);

        const string batchId = "batch-test";
        await store.BeginArchiveBatchAsync(
            batchId,
            0,
            before.LastUpRowId,
            0,
            before.LastOwnRowId,
            "batches/batch-test/manifest.json",
            CancellationToken.None);

        var progress = await store.CommitArchiveBatchAsync(
            batchId,
            before.LastUpRowId,
            before.LastOwnRowId,
            1234,
            CancellationToken.None);

        Assert.Equal(before.LastUpRowId, progress.LastUpRowId);
        Assert.Equal(before.LastOwnRowId, progress.LastOwnRowId);
        Assert.Equal(1234, progress.ArchivedBytes);
        Assert.Equal(
            0,
            await store.GetUnarchivedBytesAsync(
                progress.LastUpRowId,
                progress.LastOwnRowId,
                CancellationToken.None));

        var after = await store.ReadArchiveRowsAsync(
            progress.LastUpRowId,
            progress.LastOwnRowId,
            100,
            CancellationToken.None);
        Assert.Empty(after.Up);
        Assert.Empty(after.Own);

        var heads = await store.GetChainHeadsAsync(clientId, CancellationToken.None);
        Assert.Equal(1L, heads.Up?.RetainedFromIndex);
        Assert.Equal(1L, heads.Own?.RetainedFromIndex);

        // Retrying the same committed batch must not delete or count anything twice.
        var again = await store.CommitArchiveBatchAsync(
            batchId,
            before.LastUpRowId,
            before.LastOwnRowId,
            1234,
            CancellationToken.None);
        Assert.Equal(progress.ArchivedBytes, again.ArchivedBytes);
    }
}
