using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

/// <summary>
///     Ordinary-draw path only: replay the recorded payload, cross-check the proof
///     against itself, then sign a receipt over the canonical proof hash.
/// </summary>
public sealed class AttestationService(
    WitnessStore store,
    ISigningKeyProvider keyProvider,
    ILogger<AttestationService> logger)
{
    private const string ProofFormat = "secrandom-draw-proof/v1";

    public async Task<AttestResult> AttestAsync(
        string clientId,
        DrawProof proof,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();

        ValidateBasic(proof);

        byte[] payload;
        byte[] auditPayload;
        try
        {
            payload = Base64Url.Decode(proof.Payload);
            auditPayload = Base64Url.Decode(proof.AuditPayload);
        }
        catch (FormatException)
        {
            throw new WitnessValidationException("invalid_base64url", "Payload and AuditPayload must be base64url.");
        }

        if (payload.Length == 0 || auditPayload.Length == 0)
            throw new WitnessValidationException("empty_payload", "Payload and AuditPayload are required.");

        if (!VerificationWireCodec.TryDecodeProofPayload(payload, out var input, out _, out _))
            throw new WitnessValidationException("payload_undecodable", "The proof payload is not a supported draw frame.");

        var expectedAlgorithmId = VerificationWireCodec.GetAlgorithmId(input.SamplingMode);
        if (!string.Equals(proof.AlgorithmId, expectedAlgorithmId, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_id_mismatch",
                "algorithmId does not match the sampling mode recorded in the payload.");
        }

        var replay = ProofReplayService.Replay(payload, proof.Mode, proof.AlgorithmEngineVersion);
        switch (replay.Status)
        {
            case ProofReplayStatus.Reproduced:
                break;
            case ProofReplayStatus.Mismatch:
                throw new WitnessValidationException(
                    "replay_mismatch",
                    "The recorded winners do not match the winners produced by replaying the recorded inputs.");
            case ProofReplayStatus.NoLocalSeed:
                throw new WitnessValidationException(
                    "formal_notarization_not_supported",
                    "This witness currently supports ordinary OfflineReproducible proofs only.");
            case ProofReplayStatus.UnsupportedFormat:
            default:
                throw new WitnessValidationException(
                    "replay_unsupported",
                    replay.Detail ?? "The proof payload or engine version is not supported by this witness.");
        }

        var consistency = ProofConsistency.Check(proof);
        var blocking = consistency.Issues
            .Where(issue => issue != ProofConsistencyIssue.GateEvidenceMissing)
            .ToArray();

        if (blocking.Length > 0)
        {
            throw new WitnessValidationException(
                "proof_inconsistent",
                "The proof disagrees with itself: " + string.Join(", ", blocking));
        }

        if (!consistency.InputHashVerified)
            throw new WitnessValidationException("input_hash_mismatch", "inputHash does not match the recorded payload and audit bytes.");

        if (!consistency.ResultMatchesPayload)
            throw new WitnessValidationException("result_payload_mismatch", "result.winnerRecordIds does not match the payload response frame.");

        var proofHash = AttestedProofHash.Compute(proof);
        var payloadHash = AttestedProofHash.ComputeSha256Base64Url(payload);
        var auditPayloadHash = AttestedProofHash.ComputeSha256Base64Url(auditPayload);

        var result = await store.AttestAsync(
                clientId,
                proof,
                proofHash,
                payloadHash,
                auditPayloadHash,
                keyProvider.KeyId,
                receipt =>
                {
                    var receiptBytes = JsonSerializer.SerializeToUtf8Bytes(receipt, WitnessJson.Options);
                    var signature = keyProvider.Sign(receiptBytes);
                    return Base64Url.Encode(receiptBytes) + "." + Base64Url.Encode(signature);
                },
                cancellationToken)
            .ConfigureAwait(false);

        stopwatch.Stop();
        logger.LogInformation(
            "Attestation completed. ProofId={ProofId}, ClientId={ClientId}, ChainStatus={ChainStatus}, ElapsedMs={ElapsedMs}",
            proof.ProofId,
            clientId,
            result.Status,
            stopwatch.ElapsedMilliseconds);

        return result;
    }

    private static void ValidateBasic(DrawProof proof)
    {
        if (proof.ProofId == Guid.Empty)
            throw new WitnessValidationException("proof_id_required", "proofId is required.");

        if (!string.Equals(proof.Format, ProofFormat, StringComparison.Ordinal))
            throw new WitnessValidationException("unsupported_proof_format", $"Unsupported proof format '{proof.Format}'.");

        if (proof.Mode != VerificationProofMode.OfflineReproducible)
            throw new WitnessValidationException(
                "formal_notarization_not_supported",
                "This witness currently supports ordinary OfflineReproducible proofs only.");

        ArgumentNullException.ThrowIfNull(proof.Result);
        if (proof.Result.WinnerRecordIds is null)
            throw new WitnessValidationException("result_required", "result.winnerRecordIds is required.");

        if (string.IsNullOrWhiteSpace(proof.InputHash)
            || string.IsNullOrWhiteSpace(proof.Payload)
            || string.IsNullOrWhiteSpace(proof.AuditPayload))
        {
            throw new WitnessValidationException(
                "proof_fields_required",
                "inputHash, payload and auditPayload are required.");
        }

        if (!string.Equals(
                proof.AlgorithmEngineVersion,
                VerificationWireCodec.AlgorithmEngineVersion,
                StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_engine_unsupported",
                $"This witness supports algorithmEngineVersion '{VerificationWireCodec.AlgorithmEngineVersion}'.");
        }
    }
}
