using SecRandom.Shared.Models.Verification;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Request for a witnessed online draw. The client sends a zero-seed draw frame and an anonymous
///     audit payload; the service supplies the entropy, computes the result, and returns a signed proof.
/// </summary>
public sealed class OnlineDrawRequest
{
    public Guid ProofId { get; init; }
    public Guid? ParentProofId { get; init; }
    public string InputHash { get; init; } = string.Empty;
    public string ZeroSeedRequest { get; init; } = string.Empty;
    public string AuditPayload { get; init; } = string.Empty;
    public string ClientNonce { get; init; } = string.Empty;

    public string AlgorithmSpecId { get; init; } = string.Empty;
    public string AlgorithmSpecHash { get; init; } = string.Empty;
    public string AlgorithmEngineVersion { get; init; } = string.Empty;
    public string AlgorithmId { get; init; } = string.Empty;
    public string CandidatePoolCommitment { get; init; } = string.Empty;
    public string RosterDigest { get; init; } = string.Empty;

    /// <summary>Readable context covered by the signed v3 proof hash.</summary>
    public DrawProofContext? Context { get; init; }

    /// <summary>
    ///     Only <c>server-csprng</c> is accepted. Beacon entropy is a client-side concern because the
    ///     client can fetch and verify a public pulse without asking this service to do it.
    /// </summary>
    public string EntropySource { get; init; } = "server-csprng";
}

public sealed class OnlineDrawResponse
{
    public DrawProof Proof { get; init; } = new();
    public string TicketId { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;

    /// <summary>
    ///     Base64url of the 32-byte server CSPRNG contribution. Together with the client nonce, ticket,
    ///     and input hash it derives the draw seed. It is also committed by the lock receipt.
    /// </summary>
    public string Entropy { get; init; } = string.Empty;

    /// <summary>
    ///     Base64url of the 32-byte draw seed actually passed to the kernel. It is derived from the
    ///     input hash, ticket, client nonce, and <see cref="Entropy" />; publishing it lets a caller
    ///     check the server did not draw with different material.
    /// </summary>
    public string Seed { get; init; } = string.Empty;

    public string EntropySource { get; init; } = "server-csprng";
}

/// <summary>Signed lock receipt returned inside <c>proof.witness.challenge</c>.</summary>
public sealed class OnlineDrawLockReceipt
{
    public Guid ProofId { get; init; }
    public Guid? ParentProofId { get; init; }
    public string TicketId { get; init; } = string.Empty;
    public string InputHash { get; init; } = string.Empty;
    public string RequestHash { get; init; } = string.Empty;
    public string AuditPayloadHash { get; init; } = string.Empty;
    public string CandidatePoolCommitment { get; init; } = string.Empty;
    public string RosterDigest { get; init; } = string.Empty;
    public string ContextHash { get; init; } = string.Empty;
    public string AlgorithmSpecId { get; init; } = string.Empty;
    public string AlgorithmSpecHash { get; init; } = string.Empty;
    public string AlgorithmEngineVersion { get; init; } = string.Empty;
    public string AlgorithmId { get; init; } = string.Empty;
    public string ClientNonce { get; init; } = string.Empty;
    public string ServerNonce { get; init; } = string.Empty;
    public DateTimeOffset LockedAtUtc { get; init; }
    public string KeyId { get; init; } = string.Empty;
    public string Role { get; init; } = "server-notary-lock";
}
