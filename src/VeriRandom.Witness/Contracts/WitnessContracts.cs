using SecRandom.Shared.Models.Verification;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Signed receipt payload. The property set and JSON shape must stay compatible with
///     <c>SecRandom.Services.Verification.WitnessReceipt</c> in the client.
/// </summary>
public sealed class WitnessReceipt
{
    public Guid ProofId { get; init; }
    public string InputHash { get; init; } = string.Empty;
    public string PayloadHash { get; init; } = string.Empty;
    public string AuditPayloadHash { get; init; } = string.Empty;
    public string ProofHash { get; init; } = string.Empty;
    public string? LockReceiptHash { get; init; }
    public string? CandidatePoolCommitment { get; init; }
    public string? RosterDigest { get; init; }
    public string? AlgorithmSpecId { get; init; }
    public string? AlgorithmSpecHash { get; init; }
    public string? ClientNonce { get; init; }
    public string? ServerNonce { get; init; }
    public VerificationProofMode Mode { get; init; }
    public string KeyId { get; init; } = string.Empty;
    public DateTimeOffset AttestedAtUtc { get; init; }
    public string? Role { get; init; }
}

/// <summary>Response envelope parsed by <c>WitnessClient.AttestAsync</c>.</summary>
public sealed class WitnessAttestationResponse
{
    public string Token { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;
    public WitnessChainAnchor? Chain { get; init; }
}

/// <summary>
///     Chain comparison result. The client only raises alerts for
///     <c>broken</c>, <c>gap</c>, <c>behind</c> and <c>conflict</c>.
/// </summary>
public sealed class WitnessChainAnchor
{
    public string Status { get; init; } = string.Empty;
    public long? HeadIndex { get; init; }
    public string? HeadHash { get; init; }
    public int Breaks { get; init; }
}

public sealed record AttestResult(
    string Token,
    string KeyId,
    WitnessChainAnchor? Chain,
    string Status);

public sealed class WitnessValidationException(string code, string message, int statusCode = 400)
    : Exception(message)
{
    public string Code { get; } = code;
    public int StatusCode { get; } = statusCode;
}
