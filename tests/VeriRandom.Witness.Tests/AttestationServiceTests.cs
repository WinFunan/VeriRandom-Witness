using Microsoft.Extensions.Logging.Abstractions;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class AttestationServiceTests
{
    [Fact]
    public async Task Attest_SignsReceiptAndAnchorsChain()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(
            Path.Combine(temp.Path, "witness.db"),
            NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");
        var first = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);

        var result = await service.AttestAsync(clientId, first, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
        Assert.Equal("genesis", result.Chain?.Status);
        Assert.Equal(1L, result.Chain?.HeadIndex);

        var receipt = ReceiptVerifier.Verify(result.Token, key);
        Assert.Equal(first.ProofId, receipt.ProofId);
        Assert.Equal(first.InputHash, receipt.InputHash);
        Assert.Equal(AttestedProofHash.Compute(first), receipt.ProofHash);
        Assert.Equal(VerificationProofMode.OfflineReproducible, receipt.Mode);
        Assert.Equal("server-replay", receipt.Role);

        var duplicate = await service.AttestAsync(clientId, first, CancellationToken.None);
        Assert.Equal("duplicate", duplicate.Status);
        Assert.Equal(result.Token, duplicate.Token);

        var second = TestProofs.Create(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow.AddSeconds(1),
            chainIndex: 2,
            previousHash: first.Chain!.SelfHash);

        var secondResult = await service.AttestAsync(clientId, second, CancellationToken.None);

        Assert.Equal("continuous", secondResult.Status);
        Assert.Equal(2L, secondResult.Chain?.HeadIndex);
        Assert.Equal(second.Chain!.SelfHash, secondResult.Chain?.HeadHash);
    }

    [Fact]
    public async Task Attest_RejectsTamperedTopLevelResult()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);

        var proof = TestProofs.Create(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            chainIndex: 1,
            winnerOverride: [Guid.NewGuid()]);

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => service.AttestAsync(Guid.NewGuid().ToString("D"), proof, CancellationToken.None));

        Assert.Equal("proof_inconsistent", exception.Code);
    }

    [Fact]
    public async Task Attest_RejectsBadChainSelfHash()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);

        var proof = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        proof = proof with
        {
            Chain = new DrawProofChain
            {
                FormatVersion = 1,
                Index = 1,
                PrevHash = string.Empty,
                SelfHash = "not-the-right-hash"
            }
        };

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => service.AttestAsync(Guid.NewGuid().ToString("D"), proof, CancellationToken.None));

        Assert.Equal("chain_hash_mismatch", exception.Code);
    }

    [Fact]
    public async Task Attest_ReportsBehindForRebuiltChain()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var first = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await service.AttestAsync(clientId, first, CancellationToken.None);

        var second = TestProofs.Create(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow.AddSeconds(1),
            chainIndex: 2,
            previousHash: first.Chain!.SelfHash);
        await service.AttestAsync(clientId, second, CancellationToken.None);

        // A deleted-and-rebuilt local chain starts over at index 1 with a different proof.
        var rebuilt = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow.AddSeconds(2), chainIndex: 1);
        var result = await service.AttestAsync(clientId, rebuilt, CancellationToken.None);

        Assert.Equal("behind", result.Status);
        Assert.Equal("behind", result.Chain?.Status);
        Assert.Equal(2L, result.Chain?.HeadIndex);
    }

    [Fact]
    public async Task Attest_ReportsGapForSkippedPosition()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var first = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await service.AttestAsync(clientId, first, CancellationToken.None);

        var skipped = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow.AddSeconds(1), chainIndex: 3);
        var result = await service.AttestAsync(clientId, skipped, CancellationToken.None);

        Assert.Equal("gap", result.Status);
        Assert.Equal(3L, result.Chain?.HeadIndex);
    }
}
