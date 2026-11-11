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
        AppendString(hash, proof.LegacyKernelVersion);
        AppendString(hash, proof.InputHash);
        AppendString(hash, proof.Payload);
        AppendString(hash, proof.AuditPayload);
        AppendInt32(hash, proof.Result.WinnerRecordIds.Count);
        foreach (var winnerRecordId in proof.Result.WinnerRecordIds)
            AppendString(hash, winnerRecordId.ToString("N"));
        AppendString(hash, proof.Witness?.Challenge);
        AppendString(hash, proof.Witness?.KeyId);
        return Base64Url.Encode(hash.GetHashAndReset());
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
