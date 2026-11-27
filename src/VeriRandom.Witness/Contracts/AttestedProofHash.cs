using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SecRandom.Shared.Models.Verification;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Canonical proof hash signed by the witness receipt.
///     This is a deliberate copy of <c>WitnessClient.ComputeAttestedProofHash</c>: the
///     field order, the <c>null = -1</c> rule, the little-endian lengths and the .NET
///     tick count are all part of the wire contract and must not change independently.
/// </summary>
public static class AttestedProofHash
{
    public static string Compute(DrawProof proof)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(proof.Result);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendString(hash, proof.Format);
        AppendString(hash, proof.ProofId.ToString("N"));
        AppendString(hash, proof.ParentProofId?.ToString("N"));
        AppendInt32(hash, (int)proof.Mode);
        AppendInt64(hash, proof.CreatedAtUtc.UtcDateTime.Ticks);
        AppendString(hash, proof.AlgorithmId);
        AppendString(hash, proof.AlgorithmEngineVersion);
        if (!string.IsNullOrEmpty(proof.AlgorithmSpecId)
            || !string.IsNullOrEmpty(proof.AlgorithmSpecHash)
            || !string.IsNullOrEmpty(proof.CandidatePoolCommitment))
        {
            AppendInt32(hash, 0x53504543);
            AppendString(hash, proof.AlgorithmSpecId);
            AppendString(hash, proof.AlgorithmSpecHash);
            AppendString(hash, proof.CandidatePoolCommitment);
        }
        AppendString(hash, proof.LegacyKernelVersion);
        AppendString(hash, proof.InputHash);
        AppendString(hash, proof.Payload);
        AppendString(hash, proof.AuditPayload);
        AppendInt32(hash, proof.Result.WinnerRecordIds.Count);
        foreach (var winnerRecordId in proof.Result.WinnerRecordIds)
            AppendString(hash, winnerRecordId.ToString("N"));
        AppendString(hash, proof.Witness?.Challenge);
        AppendString(hash, proof.Witness?.KeyId);
        if (proof.Format is DrawProof.FormatV2 or DrawProof.FormatV3)
            AppendContext(hash, proof.Context);
        return Base64Url.Encode(hash.GetHashAndReset());
    }

    private static void AppendContext(IncrementalHash hash, DrawProofContext? context)
    {
        if (context is null)
        {
            AppendInt32(hash, -1);
            return;
        }

        AppendInt32(hash, 0);
        AppendString(hash, context.Channel);
        AppendString(hash, context.SettingsType);
        AppendString(hash, context.DrawMode);
        AppendString(hash, context.SamplingMode);
        AppendString(hash, context.AlgorithmProfile);
        AppendInt32(hash, context.RequestedCount);
        AppendInt32(hash, context.Pool?.CandidateCount ?? 0);
        AppendInt32(hash, context.Pool?.DrawableCount ?? 0);
        AppendInt32(hash, context.Pool?.ZeroWeightCount ?? 0);
        AppendInt32(hash, context.Pool?.GuaranteedCount ?? 0);
        AppendInt32(hash, context.Pool?.ExcludedCount ?? 0);
        AppendString(hash, context.Scope?.History);
        AppendInt32(hash, context.Scope?.FilterKinds?.Count ?? 0);
        foreach (var filterKind in context.Scope?.FilterKinds ?? [])
            AppendString(hash, filterKind);
        AppendInt32(hash, context.Orchestration?.Round ?? -1);
        AppendInt32(hash, context.Orchestration?.RoundCount ?? -1);
        AppendString(hash, context.Roster?.Kind);
        AppendInt32(hash, context.Roster?.EntryCount ?? 0);
        AppendString(hash, context.Roster?.DigestFormat);
        AppendString(hash, context.Roster?.Digest);
        if (!string.IsNullOrEmpty(context.Roster?.DigestSalt))
            AppendString(hash, context.Roster.DigestSalt);
        if (!string.IsNullOrEmpty(context.CandidatePoolCommitment))
            AppendString(hash, context.CandidatePoolCommitment);
        AppendString(hash, context.Environment?.AppVersion);
        AppendString(hash, context.Environment?.PlatformFamily);
        AppendInt32(hash, context.Environment?.TimeZoneOffsetMinutes ?? 0);
        AppendString(hash, context.SessionId.ToString("N"));
    }

    public static string ComputeSha256Base64Url(ReadOnlySpan<byte> bytes) =>
        Base64Url.Encode(SHA256.HashData(bytes));

    private static void AppendString(IncrementalHash hash, string? value)
    {
        if (value is null)
        {
            AppendInt32(hash, -1);
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        AppendInt32(hash, bytes.Length);
        hash.AppendData(bytes);
    }

    private static void AppendInt32(IncrementalHash hash, int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(buffer, value);
        hash.AppendData(buffer);
    }

    private static void AppendInt64(IncrementalHash hash, long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, value);
        hash.AppendData(buffer);
    }
}
