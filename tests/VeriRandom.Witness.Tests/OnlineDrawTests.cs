using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using SecRandom.Core.Models.Verification;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Tests;

public sealed class OnlineDrawTests
{
    [Fact]
    public async Task OnlineDraw_ReturnsSignedProofAndServerEntropy()
    {
        using var fixture = new Fixture();
        var request = fixture.CreateRequest();
        var response = await fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None);

        Assert.Equal(request.ProofId, response.Proof.ProofId);
        Assert.Equal(request.ParentProofId, response.Proof.ParentProofId);
        Assert.Equal(DrawProof.FormatV3, response.Proof.Format);
        Assert.Equal(VerificationProofMode.OnlineWitnessed, response.Proof.Mode);
        Assert.Equal(request.InputHash, response.Proof.InputHash);
        Assert.Equal(request.AlgorithmId, response.Proof.AlgorithmId);
        Assert.Equal(request.AlgorithmEngineVersion, response.Proof.AlgorithmEngineVersion);
        Assert.Equal(request.AlgorithmSpecId, response.Proof.AlgorithmSpecId);
        Assert.Equal(request.AlgorithmSpecHash, response.Proof.AlgorithmSpecHash);
        Assert.Equal(request.CandidatePoolCommitment, response.Proof.CandidatePoolCommitment);
        Assert.NotNull(response.Proof.Context);
        Assert.Equal("server-csprng", response.EntropySource);
        Assert.Equal(32, Base64Url.Decode(response.Entropy).Length);
        Assert.Equal(32, Base64Url.Decode(response.Seed).Length);
        Assert.Equal(fixture.Key.KeyId, response.KeyId);
        Assert.False(string.IsNullOrEmpty(response.TicketId));

        var lockReceipt = ReceiptVerifier.VerifyToken<OnlineDrawLockReceipt>(
            response.Proof.Witness?.Challenge ?? string.Empty,
            fixture.Key);
        var receipt = ReceiptVerifier.Verify(response.Proof.Witness?.Receipt ?? string.Empty, fixture.Key);

        Assert.Equal("server-notary-lock", lockReceipt.Role);
        Assert.Equal(response.TicketId, lockReceipt.TicketId);
        Assert.Equal(request.InputHash, lockReceipt.InputHash);
        Assert.Equal(request.ClientNonce, lockReceipt.ClientNonce);
        Assert.Equal(request.CandidatePoolCommitment, lockReceipt.CandidatePoolCommitment);
        Assert.Equal(request.AlgorithmSpecId, lockReceipt.AlgorithmSpecId);
        Assert.Equal(request.AlgorithmSpecHash, lockReceipt.AlgorithmSpecHash);
        Assert.Equal(request.AlgorithmEngineVersion, lockReceipt.AlgorithmEngineVersion);
        Assert.Equal(request.AlgorithmId, lockReceipt.AlgorithmId);
        Assert.Equal(request.RosterDigest, lockReceipt.RosterDigest);
        Assert.Equal(response.Entropy, lockReceipt.ServerNonce);
        Assert.Equal(
            Base64Url.Encode(VerificationSeedDerivation.DeriveOnline(
                Base64Url.Decode(request.InputHash),
                lockReceipt.TicketId,
                Base64Url.Decode(lockReceipt.ClientNonce),
                Base64Url.Decode(lockReceipt.ServerNonce))),
            response.Seed);
        var clientJsonOptions = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)
        {
            Converters =
            {
                new System.Text.Json.Serialization.JsonStringEnumConverter(
                    System.Text.Json.JsonNamingPolicy.KebabCaseLower)
            }
        };
        Assert.Equal(
            Base64Url.Encode(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(
                    request.Context,
                    clientJsonOptions)))),
            lockReceipt.ContextHash);
        Assert.Equal(
            AttestedProofHash.ComputeSha256Base64Url(
                Encoding.UTF8.GetBytes(response.Proof.Witness?.Challenge ?? string.Empty)),
            receipt.LockReceiptHash);
        Assert.Equal("server-notary", receipt.Role);
        Assert.Equal(response.Proof.ProofId, receipt.ProofId);
        Assert.Equal(response.Proof.InputHash, receipt.InputHash);
        Assert.Equal(response.Proof.CandidatePoolCommitment, receipt.CandidatePoolCommitment);
        Assert.Equal(response.Proof.AlgorithmSpecId, receipt.AlgorithmSpecId);
        Assert.Equal(response.Proof.AlgorithmSpecHash, receipt.AlgorithmSpecHash);
        Assert.Equal(response.Proof.Mode, receipt.Mode);
        Assert.Equal(AttestedProofHash.Compute(response.Proof), receipt.ProofHash);
        Assert.Equal(Base64Url.Encode(System.Security.Cryptography.SHA256.HashData(Base64Url.Decode(response.Proof.Payload))), receipt.PayloadHash);
        Assert.Equal(Base64Url.Encode(System.Security.Cryptography.SHA256.HashData(Base64Url.Decode(response.Proof.AuditPayload))), receipt.AuditPayloadHash);

        var replayed = Replay(response.Proof, lockReceipt);
        Assert.Equal(
            response.Proof.Result.WinnerRecordIds.ToArray(),
            replayed.Winners.Select(winner => winner.RecordId).ToArray());
    }

    [Fact]
    public async Task RepeatingTheSameOnlineRequest_ReusesEntropyAndProof()
    {
        using var fixture = new Fixture();
        var request = fixture.CreateRequest();

        var first = await fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None);
        var second = await fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None);

        Assert.Equal(first.TicketId, second.TicketId);
        Assert.Equal(first.Entropy, second.Entropy);
        Assert.Equal(first.Seed, second.Seed);
        Assert.Equal(first.Proof.Payload, second.Proof.Payload);
        Assert.Equal(first.Proof.Result.WinnerRecordIds, second.Proof.Result.WinnerRecordIds);
        Assert.Equal(first.Proof.Witness?.Receipt, second.Proof.Witness?.Receipt);
    }

    [Fact]
    public async Task ReusingProofIdWithDifferentRequest_IsRejected()
    {
        using var fixture = new Fixture();
        var request = fixture.CreateRequest();
        await fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None);

        var different = fixture.CreateRequest(proofId: request.ProofId, candidateCount: 4);
        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => fixture.Service.DrawAsync(fixture.ClientId, different, CancellationToken.None));

        Assert.Equal("proof_id_conflict", exception.Code);
        Assert.Equal(409, exception.StatusCode);
    }

    [Fact]
    public async Task BeaconEntropySource_IsRejected()
    {
        using var fixture = new Fixture();
        var request = fixture.CreateRequest(entropySource: "nist-beacon-v2");

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None));

        Assert.Equal("entropy_source_not_supported", exception.Code);
    }

    [Fact]
    public async Task WrongEngineVersion_IsRejected()
    {
        using var fixture = new Fixture();
        var request = fixture.CreateRequest(engineVersion: "3.5.0");

        var exception = await Assert.ThrowsAsync<WitnessValidationException>(
            () => fixture.Service.DrawAsync(fixture.ClientId, request, CancellationToken.None));

        Assert.Equal("algorithm_engine_mismatch", exception.Code);
    }

    private static VerificationKernelResult Replay(DrawProof proof, OnlineDrawLockReceipt lockReceipt)
    {
        var inputHash = Base64Url.Decode(proof.InputHash);
        var seed = VerificationSeedDerivation.DeriveOnline(
            inputHash,
            lockReceipt.TicketId,
            Base64Url.Decode(lockReceipt.ClientNonce),
            Base64Url.Decode(lockReceipt.ServerNonce));
        var payload = Base64Url.Decode(proof.Payload);
        Assert.True(VerificationWireCodec.TryDecodeProofPayload(
            payload,
            out var input,
            out _,
            out _));
        return new ManagedVerificationKernel().Draw(input, seed);
    }

    private sealed class Fixture : IDisposable
    {
        private readonly TempDirectory _temp = new();

        internal Fixture()
        {
            Store = new WitnessStore(Path.Combine(_temp.Path, "witness.db"), NullLogger<WitnessStore>.Instance);
            Store.Initialize();
            Key = new TestSigningKeyProvider();
            Service = new OnlineDrawService(
                Store,
                Key,
                NullLogger<OnlineDrawService>.Instance);
            ClientId = Guid.NewGuid().ToString("D");
        }

        internal WitnessStore Store { get; }
        internal TestSigningKeyProvider Key { get; }
        internal OnlineDrawService Service { get; }
        internal string ClientId { get; }

        internal OnlineDrawRequest CreateRequest(
            Guid? proofId = null,
            int candidateCount = 3,
            string? engineVersion = null,
            string entropySource = "server-csprng")
        {
            var candidates = Enumerable.Range(0, candidateCount)
                .Select(index => new VerificationCandidate(Guid.NewGuid(), 0, 1_000_000, false))
                .ToArray();
            var audit = Encoding.UTF8.GetBytes(
                $$"""{"format":"secrandom-anonymous-audit/v2","operation":"roll-call","requestedCount":1,"candidateCount":{{candidateCount}}}""");
            var input = new VerificationDrawInput
            {
                Kind = VerificationDrawKind.Student,
                SamplingMode = VerificationSamplingMode.HistoryBalancedWeighted,
                AlgorithmProfile = VerificationAlgorithmProfile.StudentFairNoRepeat,
                Count = 1,
                Candidates = candidates,
                AuditPayload = audit
            };

            Assert.True(VerificationAlgorithmSpecificationRegistry.TryResolve(
                input.Kind,
                input.SamplingMode,
                input.AlgorithmProfile,
                out var specification));
            var poolCommitment = VerificationWireCodec.ComputeCandidatePoolCommitment(input);
            var context = new DrawProofContext
            {
                Channel = "roll-call",
                SettingsType = "default",
                DrawMode = "no-repeat",
                SamplingMode = input.SamplingMode.ToString(),
                AlgorithmProfile = input.AlgorithmProfile.ToString(),
                RequestedCount = input.Count,
                CandidatePoolCommitment = poolCommitment,
                SessionId = Guid.NewGuid(),
                Roster = new DrawProofRoster
                {
                    Kind = "student",
                    EntryCount = candidateCount,
                    DigestFormat = "v4",
                    Digest = "test-roster-digest",
                    DigestSalt = "test-salt"
                }
            };
            var algorithmId = VerificationWireCodec.GetAlgorithmId(input.AlgorithmProfile);

            return new OnlineDrawRequest
            {
                ProofId = proofId ?? Guid.NewGuid(),
                ParentProofId = Guid.NewGuid(),
                InputHash = Base64Url.Encode(VerificationWireCodec.ComputeInputHash(input)),
                ZeroSeedRequest = Base64Url.Encode(VerificationWireCodec.EncodeDrawRequest(input, new byte[32])),
                AuditPayload = Base64Url.Encode(audit),
                ClientNonce = Base64Url.Encode(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray()),
                AlgorithmSpecId = specification.Id,
                AlgorithmSpecHash = specification.Hash,
                AlgorithmEngineVersion = engineVersion ?? VerificationWireCodec.GetFormalEngineVersion(input.SamplingMode),
                AlgorithmId = algorithmId,
                CandidatePoolCommitment = poolCommitment,
                RosterDigest = context.Roster.Digest,
                Context = context,
                EntropySource = entropySource
            };
        }

        public void Dispose()
        {
            Key.Dispose();
            _temp.Dispose();
        }
    }
}
