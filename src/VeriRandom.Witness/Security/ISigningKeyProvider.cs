namespace VeriRandom.Witness.Security;

public interface ISigningKeyProvider
{
    string KeyId { get; }

    /// <summary>Standard base64 of the SubjectPublicKeyInfo, matching the client's pinned key constant.</summary>
    string PublicKeySpkiBase64 { get; }

    void EnsureReady();

    byte[] Sign(ReadOnlySpan<byte> data);
}
