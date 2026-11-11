using Microsoft.Extensions.Logging.Abstractions;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class OwnProofAttestationTests
{
    [Fact]
    public async Task Own_GenesisDuplicateAndContinuous_AreAnchored()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var upService = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var ownService = new OwnProofAttestationService(store, key, NullLogger<OwnProofAttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var up1 = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await upService.AttestAsync(clientId, up1, CancellationToken.None);

        var own1 = TestProofs.CreateOwn(up1, ownIndex: 1, previousHash: string.Empty);
        var first = await ownService.AttestAsync(clientId, own1, CancellationToken.None);

        Assert.Equal("genesis", first.Status);
        Assert.Equal("genesis", first.Chain?.Status);

        var ownReceipt = ReceiptVerifier.VerifyToken<OwnWitnessReceipt>(first.Token, key);
        Assert.Equal(own1.ProofId, ownReceipt.ProofId);
        Assert.Equal(own1.Chain.SelfHash, ownReceipt.OwnChainHash);
        Assert.Equal(own1.Up.ChainHash, ownReceipt.UpChainHash);
        Assert.Equal(own1.Up.ProofHash, ownReceipt.UpProofHash);
        Assert.Equal("server-own-anchor", ownReceipt.Role);

        var duplicate = await ownService.AttestAsync(clientId, own1, CancellationToken.None);
        Assert.Equal("duplicate", duplicate.Status);
        Assert.Equal(first.Token, duplicate.Token);

        var up2 = TestProofs.Create(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow.AddSeconds(1),
            chainIndex: 2,
            previousHash: up1.Chain!.SelfHash);
        await upService.AttestAsync(clientId, up2, CancellationToken.None);

        var own2 = TestProofs.CreateOwn(
            up2,
            ownIndex: 2,
            previousHash: own1.Chain.SelfHash,
            pulseIndex: 123,
            sequence: 1);
        var second = await ownService.AttestAsync(clientId, own2, CancellationToken.None);

        Assert.Equal("continuous", second.Status);
        Assert.Equal(2L, second.Chain?.HeadIndex);

        var heads = await store.GetChainHeadsAsync(clientId, CancellationToken.None);
        Assert.NotNull(heads.Up);
        Assert.NotNull(heads.Own);
        Assert.Equal(2L, heads.Up!.HeadIndex);
        Assert.Equal(2L, heads.Own!.HeadIndex);
        Assert.Equal(own2.Chain.SelfHash, heads.Own.HeadHash);
    }

    [Fact]
    public async Task Own_BeforeUp_IsRejected()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var ownService = new OwnProofAttestationService(store, key, NullLogger<OwnProofAttestationService>.Instance);

        var up = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        var own = TestProofs.CreateOwn(up, ownIndex: 1, previousHash: string.Empty);

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => ownService.AttestAsync(Guid.NewGuid().ToString("D"), own, CancellationToken.None));

        Assert.Equal("up_not_anchored", exception.Code);
    }

    [Fact]
    public async Task Own_WithMismatchedUpReference_IsRejected()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var upService = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var ownService = new OwnProofAttestationService(store, key, NullLogger<OwnProofAttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var up = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await upService.AttestAsync(clientId, up, CancellationToken.None);

        var own = TestProofs.CreateOwn(up, ownIndex: 1, previousHash: string.Empty);
        var wrongReference = new OwnProofUpReference
        {
            ChainIndex = own.Up.ChainIndex,
            ChainHash = "wrong-up-chain",
            ProofHash = own.Up.ProofHash
        };
        var wrongSelfHash = WitnessOwnChain.ComputeSelfHash(
            own.Chain.Index,
            own.Chain.PrevHash,
            wrongReference.ChainIndex,
            wrongReference.ChainHash,
            own.Beacon.PulseIndex,
            own.Beacon.Sequence);

        var tampered = own with
        {
            Up = wrongReference,
            Chain = new OwnProofChain
            {
                FormatVersion = own.Chain.FormatVersion,
                Index = own.Chain.Index,
                PrevHash = own.Chain.PrevHash,
                SelfHash = wrongSelfHash
            }
        };

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => ownService.AttestAsync(clientId, tampered, CancellationToken.None));

        Assert.Equal("up_reference_mismatch", exception.Code);
    }

    [Fact]
    public async Task Own_WithBadSelfHash_IsRejected()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();

        using var key = new TestSigningKeyProvider();
        var upService = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var ownService = new OwnProofAttestationService(store, key, NullLogger<OwnProofAttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        var up = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        await upService.AttestAsync(clientId, up, CancellationToken.None);

        var own = TestProofs.CreateOwn(up, ownIndex: 1, previousHash: string.Empty);
        var tampered = own with
        {
            Chain = new OwnProofChain
            {
                FormatVersion = own.Chain.FormatVersion,
                Index = own.Chain.Index,
                PrevHash = own.Chain.PrevHash,
                SelfHash = "bad-own-chain-hash"
            }
        };

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => ownService.AttestAsync(clientId, tampered, CancellationToken.None));

        Assert.Equal("own_chain_hash_mismatch", exception.Code);
    }
}
