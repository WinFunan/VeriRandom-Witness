using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;

namespace VeriRandom.Witness.Tests;

public sealed class KernelReplayTests
{
    [Fact]
    public void Replay_ReproducesRecordedWinners()
    {
        var proof = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);

        var report = ProofReplayService.Replay(
            Base64Url.Decode(proof.Payload),
            proof.Mode,
            proof.AlgorithmEngineVersion);

        Assert.Equal(ProofReplayStatus.Reproduced, report.Status);
        Assert.True(report.IsReproduced);
    }

    [Fact]
    public void Consistency_DetectsTopLevelResultMismatch()
    {
        var proof = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        var tampered = proof with
        {
            Result = new DrawProofResult { WinnerRecordIds = [Guid.NewGuid()] }
        };

        var report = ProofConsistency.Check(tampered);

        Assert.Contains(ProofConsistencyIssue.ResultDisagreesWithPayload, report.Issues);
    }

    [Fact]
    public void Replay_DetectsResponseFrameMismatch()
    {
        var proof = TestProofs.Create(Guid.NewGuid(), DateTimeOffset.UtcNow, chainIndex: 1);
        var payload = Base64Url.Decode(proof.Payload);

        // The response frame's last byte is part of the recorded occurrence index.
        payload[^1] ^= 0xFF;

        var report = ProofReplayService.Replay(payload, proof.Mode, proof.AlgorithmEngineVersion);

        Assert.NotEqual(ProofReplayStatus.Reproduced, report.Status);
    }
}
