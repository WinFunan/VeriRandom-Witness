using System.Text.Json.Serialization;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Signed acknowledgment that the witness anchored one Own-chain node. The Own
///     chain is supplementary: this receipt records the reference position, it does
///     not turn the Own chain into a fairness input.
/// </summary>
public sealed class OwnWitnessReceipt
{
    public Guid ProofId { get; init; }
    public string OwnChainHash { get; init; } = string.Empty;
    public string UpChainHash { get; init; } = string.Empty;
    public string UpProofHash { get; init; } = string.Empty;
    public long PulseIndex { get; init; }
    public long Sequence { get; init; }
    public string KeyId { get; init; } = string.Empty;
    public DateTimeOffset AttestedAtUtc { get; init; }
    public string? Role { get; init; }
}

public sealed class OwnProofAttestationResponse
{
    public string Token { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;
    public WitnessChainAnchor? Chain { get; init; }
}

public sealed record OwnAttestResult(
    string Token,
    string KeyId,
    WitnessChainAnchor? Chain,
    string Status);

public sealed class ChainHeadResponse
{
    public string ClientId { get; init; } = string.Empty;

    // Force explicit nulls so an absent chain is distinguishable from a serializer
    // default that silently drops the property.
    [JsonPropertyName("up")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public ChainHeadInfo? Up { get; init; }

    [JsonPropertyName("own")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public ChainHeadInfo? Own { get; init; }
}

public sealed class ChainHeadInfo
{
    public long HeadIndex { get; init; }
    public string HeadHash { get; init; } = string.Empty;
    public int Breaks { get; init; }
    public long RetainedFromIndex { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ChainHeadState(
    long HeadIndex,
    string HeadHash,
    int Breaks,
    long RetainedFromIndex,
    DateTimeOffset UpdatedAtUtc);

public sealed record ChainHeads(ChainHeadState? Up, ChainHeadState? Own);
