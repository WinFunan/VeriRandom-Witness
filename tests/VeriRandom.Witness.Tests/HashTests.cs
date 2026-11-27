using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;

namespace VeriRandom.Witness.Tests;

public sealed class HashTests
{
    [Fact]
    public void AttestedProofHash_MatchesIndependentVector()
    {
        var proof = new DrawProof
        {
            Format = "secrandom-draw-proof/v1",
            ProofId = Guid.Parse("11111111-1111-1111-1111-111111111111"),
            Mode = VerificationProofMode.OfflineReproducible,
            CreatedAtUtc = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            AlgorithmId = "secrandom-fairdraw-history-balanced-weighted-chacha20/v3",
            AlgorithmEngineVersion = "3.3.0",
            InputHash = "input-hash",
            Payload = "payload-value",
            AuditPayload = "audit-value",
            Result = new DrawProofResult
            {
                WinnerRecordIds =
                [
                    Guid.Parse("22222222-2222-2222-2222-222222222222"),
                    Guid.Parse("33333333-3333-3333-3333-333333333333")
                ]
            }
        };

        Assert.Equal(
            "YRWvONU1WzAbfVZXAFkNZRwrmNZhraSCQOTzceRrDOg",
            AttestedProofHash.Compute(proof));
    }

    [Fact]
    public void WitnessChain_MatchesIndependentVector()
    {
        Assert.Equal(
            "fP5kYYKIUbdl-OjJGyGws2iu3Q0EpUzDTDp5VWkTupI",
            WitnessChain.ComputeSelfHash(
                1,
                string.Empty,
                "YRWvONU1WzAbfVZXAFkNZRwrmNZhraSCQOTzceRrDOg"));
    }

    [Fact]
    public void AttestedProofHash_V2Context_MatchesIndependentVector()
    {
        var proof = new DrawProof
        {
            Format = DrawProof.FormatV2,
            ProofId = Guid.Parse("11111111-1111-1111-1111-111111111111"),
            Mode = VerificationProofMode.OfflineReproducible,
            CreatedAtUtc = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            AlgorithmId = "secrandom-fairdraw-history-balanced-weighted-chacha20/v3",
            AlgorithmEngineVersion = "3.5.0",
            AlgorithmSpecId = "spec-id",
            AlgorithmSpecHash = "spec-hash",
            CandidatePoolCommitment = "pool-commitment",
            InputHash = "input-hash",
            Payload = "payload-value",
            AuditPayload = "audit-value",
            Context = new DrawProofContext
            {
                Channel = "rollCall",
                SettingsType = "student",
                DrawMode = "no-repeat",
                SamplingMode = "history-balanced",
                AlgorithmProfile = "student-fair-no-repeat",
                RequestedCount = 1,
                Pool = new DrawProofPool
                {
                    CandidateCount = 3,
                    DrawableCount = 3
                },
                Scope = new DrawProofScope { History = "global" },
                Roster = new DrawProofRoster
                {
                    Kind = "student",
                    EntryCount = 3,
                    DigestFormat = "v4",
                    Digest = "digest",
                    DigestSalt = "salt"
                },
                CandidatePoolCommitment = "pool-commitment",
                Environment = new DrawProofEnvironment
                {
                    AppVersion = "v3.5.0",
                    PlatformFamily = "windows",
                    TimeZoneOffsetMinutes = 480
                },
                SessionId = Guid.Parse("44444444-4444-4444-4444-444444444444")
            },
            Result = new DrawProofResult
            {
                WinnerRecordIds =
                [
                    Guid.Parse("22222222-2222-2222-2222-222222222222"),
                    Guid.Parse("33333333-3333-3333-3333-333333333333")
                ]
            }
        };

        Assert.Equal(
            "9d9EyfuNrzDe5Q2baqz11po0-1NHv4mHteLh_4kH0B0",
            AttestedProofHash.Compute(proof));
    }

    [Fact]
    public void WitnessOwnChain_MatchesIndependentVector()
    {
        Assert.Equal(
            "cF9aiq1xQWFo2u4lFz0DNAlIkTvF_BZyN-BVrlJ3f8o",
            WitnessOwnChain.ComputeSelfHash(
                1,
                string.Empty,
                1,
                "up-hash",
                123,
                0));
    }
}
