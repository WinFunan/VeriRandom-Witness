using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using SecRandom.Core.Models.Verification;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Security;

namespace VeriRandom.Witness.Tests;

internal static class TestProofs
{
    internal static readonly byte[] Seed = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();

    private static readonly Guid Alice = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid Bob = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly Guid Carol = Guid.Parse("33333333-3333-3333-3333-333333333333");

    internal static DrawProof Create(
        Guid proofId,
        DateTimeOffset createdAt,
        long chainIndex = 0,
        string previousHash = "",
        Guid[]? winnerOverride = null,
        string? engineVersion = null,
        string format = "secrandom-draw-proof/v1")
    {
        var auditPayload = Encoding.UTF8.GetBytes(
            """{"format":"secrandom-anonymous-audit/v2","operation":"roll-call","requestedCount":1,"candidateCount":3}""");

        var input = new VerificationDrawInput
        {
            Kind = VerificationDrawKind.Student,
            SamplingMode = VerificationSamplingMode.HistoryBalancedWeighted,
            AlgorithmProfile = VerificationAlgorithmProfile.StudentFairNoRepeat,
            Count = 1,
            Candidates =
            [
                new VerificationCandidate(Alice, 0, 1_000_000, false),
                new VerificationCandidate(Bob, 0, 1_000_000, false),
                new VerificationCandidate(Carol, 0, 1_000_000, false)
            ],
            AuditPayload = auditPayload
        };

        return CreateFromInput(
            input,
            proofId,
            createdAt,
            chainIndex,
            previousHash,
            winnerOverride,
            engineVersion,
            format);
    }

    internal static DrawProof CreateFromInput(
        VerificationDrawInput input,
        Guid proofId,
        DateTimeOffset createdAt,
        long chainIndex = 0,
        string previousHash = "",
        Guid[]? winnerOverride = null,
        string? engineVersion = null,
        string format = "secrandom-draw-proof/v1",
        DrawProofContext? context = null,
        bool includeCandidatePoolCommitment = false,
        string? algorithmSpecId = null,
        string? algorithmSpecHash = null)
    {
        var kernelResult = new ManagedVerificationKernel().Draw(input, Seed);
        var payload = VerificationWireCodec.EncodeProofPayload(input, Seed, kernelResult.Winners);

        var proof = new DrawProof
        {
            Format = format,
            ProofId = proofId,
            Mode = VerificationProofMode.OfflineReproducible,
            CreatedAtUtc = createdAt,
            AlgorithmId = VerificationWireCodec.GetAlgorithmId(input.AlgorithmProfile),
            AlgorithmEngineVersion = engineVersion ?? VerificationWireCodec.AlgorithmEngineVersion,
            AlgorithmSpecId = algorithmSpecId,
            AlgorithmSpecHash = algorithmSpecHash,
            CandidatePoolCommitment = includeCandidatePoolCommitment
                ? VerificationWireCodec.ComputeCandidatePoolCommitment(input)
                : null,
            InputHash = Base64Url.Encode(VerificationWireCodec.ComputeInputHash(input)),
            Payload = Base64Url.Encode(payload),
            AuditPayload = Base64Url.Encode(input.AuditPayload),
            Context = context,
            Result = new DrawProofResult
            {
                WinnerRecordIds = winnerOverride
                                   ?? kernelResult.Winners.Select(winner => winner.RecordId).ToArray()
            }
        };

        if (chainIndex > 0)
        {
            var proofHash = AttestedProofHash.Compute(proof);
            proof = proof with
            {
                Chain = new DrawProofChain
                {
                    FormatVersion = 1,
                    Index = chainIndex,
                    PrevHash = previousHash,
                    SelfHash = WitnessChain.ComputeSelfHash(chainIndex, previousHash, proofHash)
                }
            };
        }

        return proof;
    }

    internal static OwnProof CreateOwn(
        DrawProof upProof,
        long ownIndex,
        string previousHash,
        long pulseIndex = 123,
        long sequence = 0)
    {
        var upChain = upProof.Chain
                      ?? throw new InvalidOperationException("Own proof tests require a chained Up proof.");
        var upProofHash = AttestedProofHash.Compute(upProof);
        var beacon = new DrawProofBeacon
        {
            Provider = "nist-beacon-v2",
            Endpoint = "https://beacon.nist.gov/beacon/2.0/pulse/last",
            PulseIndex = pulseIndex,
            ChainIndex = 1,
            PeriodSeconds = 60,
            PulseTimeStamp = new DateTimeOffset(2026, 1, 2, 3, 4, 0, TimeSpan.Zero),
            OutputValue = "00",
            SignatureValue = "00",
            CertificateId = "test",
            CipherSuite = 0,
            BeaconSources = ["nist-beacon-v2"],
            Sequence = sequence,
            Derivation = "test"
        };
        var selfHash = WitnessOwnChain.ComputeSelfHash(
            ownIndex,
            previousHash,
            upChain.Index,
            upChain.SelfHash,
            pulseIndex,
            sequence);

        return new OwnProof
        {
            ProofId = upProof.ProofId,
            CreatedAtUtc = upProof.CreatedAtUtc,
            Up = new OwnProofUpReference
            {
                ChainIndex = upChain.Index,
                ChainHash = upChain.SelfHash,
                ProofHash = upProofHash
            },
            Beacon = beacon,
            Chain = new OwnProofChain
            {
                FormatVersion = 1,
                Index = ownIndex,
                PrevHash = previousHash,
                SelfHash = selfHash
            }
        };
    }
}

/// <summary>
///     Test-only signer built on BouncyCastle so the receipt contract tests do not depend on the
///     host's CNG provider. The production service still signs through .NET ECDsa / Windows CNG.
/// </summary>
internal sealed class TestSigningKeyProvider : ISigningKeyProvider, IDisposable
{
    private readonly ECPrivateKeyParameters _privateKey;
    private readonly ECPublicKeyParameters _publicKey;
    private readonly string _publicKeySpkiBase64;

    internal TestSigningKeyProvider()
    {
        var curve = SecNamedCurves.GetByName("secp256r1");
        var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(domain, new SecureRandom()));
        var pair = generator.GenerateKeyPair();

        _privateKey = (ECPrivateKeyParameters)pair.Private;
        _publicKey = (ECPublicKeyParameters)pair.Public;
        _publicKeySpkiBase64 = Convert.ToBase64String(
            SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(_publicKey).GetDerEncoded());
    }

    public string KeyId => "test-key";

    public string PublicKeySpkiBase64 => _publicKeySpkiBase64;

    public void EnsureReady()
    {
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        var signer = SignerUtilities.GetSigner("SHA-256withECDSA");
        signer.Init(true, _privateKey);
        var bytes = data.ToArray();
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return signer.GenerateSignature();
    }

    internal bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        var verifier = SignerUtilities.GetSigner("SHA-256withECDSA");
        verifier.Init(false, _publicKey);
        var bytes = data.ToArray();
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        return verifier.VerifySignature(signature.ToArray());
    }

    public void Dispose()
    {
    }
}

internal static class ReceiptVerifier
{
    internal static WitnessReceipt Verify(string token, TestSigningKeyProvider key) =>
        VerifyToken<WitnessReceipt>(token, key);

    internal static T VerifyToken<T>(string token, TestSigningKeyProvider key)
    {
        var parts = token.Split('.');
        Assert.Equal(2, parts.Length);

        var payload = Base64Url.Decode(parts[0]);
        var signature = Base64Url.Decode(parts[1]);

        Assert.True(key.Verify(payload, signature));

        return JsonSerializer.Deserialize<T>(payload, WitnessJson.Options)
               ?? throw new InvalidDataException("Receipt payload could not be decoded.");
    }
}

internal sealed class TempDirectory : IDisposable
{
    internal string Path { get; } = System.IO.Path.Combine(
        System.IO.Path.GetTempPath(),
        "verirandom-witness-tests",
        Guid.NewGuid().ToString("N"));

    internal TempDirectory() => Directory.CreateDirectory(Path);

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, true);
        }
        catch
        {
            // Best effort: a lingering SQLite handle should not fail the test run.
        }
    }
}
