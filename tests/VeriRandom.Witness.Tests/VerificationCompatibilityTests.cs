using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using SecRandom.Core.Models.Verification;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class VerificationCompatibilityTests
{
    [Fact]
    public async Task OldThreeThreeProof_IsStillAccepted()
    {
        var (service, _, clientId) = CreateService();
        var proof = TestProofs.Create(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            engineVersion: "3.3.0", chainIndex: 1);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
    }

    [Fact]
    public async Task OrchestratedSequentialOrder_IsAccepted()
    {
        var (service, _, clientId) = CreateService();
        var input = new VerificationDrawInput
        {
            Kind = VerificationDrawKind.Student,
            SamplingMode = VerificationSamplingMode.SequentialOrder,
            AlgorithmProfile = VerificationAlgorithmProfile.StudentOrchestrated,
            Count = 3,
            Candidates =
            [
                new VerificationCandidate(Guid.NewGuid(), 0, 1, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 2, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 3, false)
            ],
            AuditPayload = Audit("roll-call", 3)
        };

        var proof = TestProofs.CreateFromInput(
            input,
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            engineVersion: VerificationWireCodec.OrchestratedAlgorithmEngineVersion,
            format: DrawProof.FormatV2,
            chainIndex: 1);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
    }

    [Fact]
    public async Task LotteryOrchestrated_IsAccepted()
    {
        var (service, _, clientId) = CreateService();
        var input = new VerificationDrawInput
        {
            Kind = VerificationDrawKind.Prize,
            SamplingMode = VerificationSamplingMode.SequentialOrder,
            AlgorithmProfile = VerificationAlgorithmProfile.LotteryOrchestrated,
            Count = 2,
            Candidates =
            [
                new VerificationCandidate(Guid.NewGuid(), 0, 1, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 2, false)
            ],
            AuditPayload = Audit("prize", 2)
        };

        var proof = TestProofs.CreateFromInput(
            input,
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            engineVersion: VerificationWireCodec.OrchestratedAlgorithmEngineVersion,
            format: DrawProof.FormatV2,
            chainIndex: 1);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
    }

    [Fact]
    public async Task GroupUniform_IsAccepted()
    {
        var (service, _, clientId) = CreateService();
        var input = new VerificationDrawInput
        {
            Kind = VerificationDrawKind.Student,
            SamplingMode = VerificationSamplingMode.GroupUniform,
            AlgorithmProfile = VerificationAlgorithmProfile.StudentGroupUniform,
            Count = 2,
            Candidates =
            [
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 1, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 1, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 2, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 2, 1_000_000, false)
            ],
            AuditPayload = Audit("roll-call", 6)
        };

        var proof = TestProofs.CreateFromInput(
            input,
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            engineVersion: VerificationWireCodec.GroupUniformAlgorithmEngineVersion,
            format: DrawProof.FormatV2,
            chainIndex: 1);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
    }

    [Fact]
    public async Task NumberUniformPermutation_IsAccepted()
    {
        var (service, _, clientId) = CreateService();
        var input = new VerificationDrawInput
        {
            Kind = VerificationDrawKind.Number,
            SamplingMode = VerificationSamplingMode.InventoryPermutation,
            AlgorithmProfile = VerificationAlgorithmProfile.NumberUniformPermutation,
            Count = 2,
            Candidates =
            [
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false)
            ],
            AuditPayload = Audit("number", 5)
        };

        var proof = TestProofs.CreateFromInput(
            input,
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            engineVersion: "3.5.0",
            format: DrawProof.FormatV2,
            chainIndex: 1);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);

        Assert.Equal("genesis", result.Status);
    }

    [Fact]
    public async Task NewProofReceipt_IncludesAlgorithmSpecAndPoolCommitment()
    {
        using var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();
        using var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        var clientId = Guid.NewGuid().ToString("D");

        const VerificationDrawKind kind = VerificationDrawKind.Student;
        const VerificationSamplingMode sampling = VerificationSamplingMode.HistoryBalancedWeighted;
        const VerificationAlgorithmProfile profile = VerificationAlgorithmProfile.StudentFairNoRepeat;
        Assert.True(VerificationAlgorithmSpecificationRegistry.TryResolve(kind, sampling, profile, out var spec));

        var input = new VerificationDrawInput
        {
            Kind = kind,
            SamplingMode = sampling,
            AlgorithmProfile = profile,
            Count = 1,
            Candidates =
            [
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false),
                new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false)
            ],
            AuditPayload = Audit("roll-call", 2)
        };

        var proof = TestProofs.CreateFromInput(
            input,
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            chainIndex: 1,
            format: DrawProof.FormatV2,
            includeCandidatePoolCommitment: true,
            algorithmSpecId: spec.Id,
            algorithmSpecHash: spec.Hash);

        var result = await service.AttestAsync(clientId, proof, CancellationToken.None);
        var receipt = ReceiptVerifier.Verify(result.Token, key);

        Assert.Equal(spec.Id, receipt.AlgorithmSpecId);
        Assert.Equal(spec.Hash, receipt.AlgorithmSpecHash);
        Assert.Equal(proof.CandidatePoolCommitment, receipt.CandidatePoolCommitment);
    }

    private static (AttestationService Service, WitnessStore Store, string ClientId) CreateService()
    {
        var temp = new TempDirectory();
        var store = new WitnessStore(Path.Combine(temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
        store.Initialize();
        var key = new TestSigningKeyProvider();
        var service = new AttestationService(store, key, NullLogger<AttestationService>.Instance);
        return (service, store, Guid.NewGuid().ToString("D"));
    }

    private static byte[] Audit(string operation, int candidateCount) =>
        Encoding.UTF8.GetBytes(
            $$"""{"format":"secrandom-anonymous-audit/v2","operation":"{{operation}}","requestedCount":1,"candidateCount":{{candidateCount}}}""");
}
