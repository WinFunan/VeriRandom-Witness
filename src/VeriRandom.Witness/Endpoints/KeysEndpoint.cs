using VeriRandom.Witness.Security;

namespace VeriRandom.Witness.Endpoints;

public static class KeysEndpoint
{
    public static IResult Handle(ISigningKeyProvider keyProvider) =>
        Results.Ok(new
        {
            keyId = keyProvider.KeyId,
            algorithm = "ECDSA-P256-SHA256",
            publicKey = keyProvider.PublicKeySpkiBase64,
            publicKeyFormat = "spki-base64",
            tokenFormat = "base64url(json-payload).base64url(der-signature)",
            attestationUrl = "/v1/proofs/attest",
            onlineDrawUrl = "/v1/online-draws"
        });
}
