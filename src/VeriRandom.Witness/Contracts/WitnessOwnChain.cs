using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Reimplementation of the client's Own-chain node hash
///     (<c>OwnProofChainStore.ComputeSelfHash</c>). The Own chain is a reference-only
///     chain: this anchor lets the server record its head without treating it as a
///     fairness input.
/// </summary>
public static class WitnessOwnChain
{
    private static readonly byte[] DomainSeparator = Encoding.ASCII.GetBytes("SecRandomProof/v3/own-chain");

    public static string ComputeSelfHash(
        long index,
        string previousHash,
        long upChainIndex,
        string upChainHash,
        long pulseIndex,
        long sequence)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(DomainSeparator);
        AppendInt64(hash, index);
        AppendString(hash, previousHash);
        AppendInt64(hash, upChainIndex);
        AppendString(hash, upChainHash);
        AppendInt64(hash, pulseIndex);
        AppendInt64(hash, sequence);
        return Base64Url.Encode(hash.GetHashAndReset());
    }

    private static void AppendString(IncrementalHash hash, string? value)
    {
        // The client's Own-chain AppendString uses value ?? string.Empty, unlike the
        // Up-chain helper's null = -1 convention.
        var bytes = Encoding.UTF8.GetBytes(value ?? string.Empty);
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
