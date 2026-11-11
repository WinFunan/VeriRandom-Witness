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
