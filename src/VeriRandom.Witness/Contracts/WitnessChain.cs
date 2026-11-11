using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     Reimplementation of the client's local Up-chain hash. The server only anchors
///     positions it can recompute from the submitted proof, so a client cannot move an
///     already-anchored proof by editing its chain metadata.
/// </summary>
public static class WitnessChain
{
    private static readonly byte[] DomainSeparator = Encoding.ASCII.GetBytes("SecRandomProof/v3/chain");

    public static string ComputeSelfHash(long index, string previousHash, string proofHash)
    {
        var previous = Encoding.ASCII.GetBytes(previousHash ?? string.Empty);
        var current = Encoding.ASCII.GetBytes(proofHash ?? string.Empty);
        var material = new byte[DomainSeparator.Length + sizeof(long) + previous.Length + current.Length];

        var offset = 0;
        DomainSeparator.CopyTo(material, offset);
        offset += DomainSeparator.Length;
        BinaryPrimitives.WriteInt64LittleEndian(material.AsSpan(offset), index);
        offset += sizeof(long);
        previous.CopyTo(material, offset);
        offset += previous.Length;
        current.CopyTo(material, offset);

        return Base64Url.Encode(SHA256.HashData(material));
    }
}
