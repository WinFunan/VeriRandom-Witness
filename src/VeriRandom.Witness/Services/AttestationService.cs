using System.Diagnostics;
using System.Text.Json;
using SecRandom.Core.Models.Verification;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

/// <summary>
///     Ordinary-draw path only: replay the recorded payload with the same kernel the
///     client used, cross-check the proof against itself, then sign a receipt over the
///     canonical proof hash.
/// </summary>
public sealed class AttestationService(
    WitnessStore store,
    ISigningKeyProvider keyProvider,
    ILogger<AttestationService> logger,
    IStoragePressureGate? pressureGate = null)
{
    private readonly IStoragePressureGate _pressureGate = pressureGate ?? NoopStoragePressureGate.Instance;

    private static readonly HashSet<string> SupportedProofFormats = new(StringComparer.Ordinal)
    {
        DrawProof.FormatV1,
        DrawProof.FormatV2,
        DrawProof.FormatV3
    };

    // 3.3.0 is the oldest generation the previous witness shipped; 3.4/3.5
    // changed audit context and added number draws without changing the replay
    // arithmetic. 3.6/3.7 are the orchestrated and group-uniform generations.
    private static readonly HashSet<string> SupportedEngineVersions = new(StringComparer.Ordinal)
    {
        "3.3.0",
        "3.4.0",
        "3.5.0",
        "3.6.0",
        "3.7.0"
    };

    public async Task<AttestResult> AttestAsync(
        string clientId,
        DrawProof proof,
        CancellationToken cancellationToken)
    {
        await _pressureGate.WaitAsync(cancellationToken).ConfigureAwait(false);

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

        if (!VerificationWireCodec.TryDecodeProofPayload(payload, out var input, out var seed, out var recorded))
            throw new WitnessValidationException("payload_undecodable", "The proof payload is not a supported draw frame.");

        ValidateEngineVersion(proof, input);
        ValidateAlgorithmId(proof, input);
        ValidateInputHash(proof, input, auditPayload);
        ValidateCandidatePoolCommitment(proof, input);
        ValidateAlgorithmSpecification(proof, input);

        if (proof.Mode == VerificationProofMode.OnlineWitnessed)
        {
            throw new WitnessValidationException(
                "formal_notarization_not_supported",
                "This witness currently supports ordinary OfflineReproducible proofs only.");
        }

        VerificationKernelResult replayed;
        try
        {
            replayed = new ManagedVerificationKernel().Draw(input, seed);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            throw new WitnessValidationException(
                "replay_unsupported",
                "The recorded input cannot be replayed by this witness: " + exception.Message);
        }

        if (!SameWinners(recorded.Winners, replayed.Winners))
        {
            throw new WitnessValidationException(
                "replay_mismatch",
                "The recorded winners do not match the winners produced by replaying the recorded inputs.");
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
            "Attestation completed. ProofId={ProofId}, ClientId={ClientId}, Format={Format}, Engine={Engine}, ChainStatus={ChainStatus}, ElapsedMs={ElapsedMs}",
            proof.ProofId,
            clientId,
            proof.Format,
            proof.AlgorithmEngineVersion,
            result.Status,
            stopwatch.ElapsedMilliseconds);

        return result;
    }

    private static void ValidateBasic(DrawProof proof)
    {
        if (proof.ProofId == Guid.Empty)
            throw new WitnessValidationException("proof_id_required", "proofId is required.");

        if (!SupportedProofFormats.Contains(proof.Format))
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

        if (!SupportedEngineVersions.Contains(proof.AlgorithmEngineVersion))
        {
            throw new WitnessValidationException(
                "algorithm_engine_unsupported",
                $"This witness supports algorithmEngineVersion 3.3.0 through 3.7.0; received '{proof.AlgorithmEngineVersion}'.");
        }
    }

    private static void ValidateEngineVersion(DrawProof proof, VerificationDrawInput input)
    {
        var required = input.SamplingMode switch
        {
            VerificationSamplingMode.SequentialOrder => VerificationWireCodec.OrchestratedAlgorithmEngineVersion,
            VerificationSamplingMode.GroupUniform => VerificationWireCodec.GroupUniformAlgorithmEngineVersion,
            _ => null
        };

        if (required is not null && !string.Equals(proof.AlgorithmEngineVersion, required, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_engine_mismatch",
                $"Sampling mode {input.SamplingMode} requires engine version {required}.");
        }
    }

    private static void ValidateAlgorithmId(DrawProof proof, VerificationDrawInput input)
    {
        // The client stamps the profile id (not the sampler id) into DrawProof.AlgorithmId.
        // Older witness builds validated the sampler id, so accept either spelling for
        // proofs created against those builds.
        var profileId = VerificationWireCodec.GetAlgorithmId(input.AlgorithmProfile);
        var samplerId = VerificationWireCodec.GetAlgorithmId(input.SamplingMode);
        if (!string.Equals(proof.AlgorithmId, profileId, StringComparison.Ordinal)
            && !string.Equals(proof.AlgorithmId, samplerId, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_id_mismatch",
                "algorithmId does not match the algorithm profile or sampling mode recorded in the payload.");
        }
    }

    private static void ValidateInputHash(DrawProof proof, VerificationDrawInput input, byte[] auditPayload)
    {
        var inputWithAudit = new VerificationDrawInput
        {
            Kind = input.Kind,
            SamplingMode = input.SamplingMode,
            AlgorithmProfile = input.AlgorithmProfile,
            Count = input.Count,
            Candidates = input.Candidates,
            AuditPayload = auditPayload
        };

        var expected = Base64Url.Encode(VerificationWireCodec.ComputeInputHash(inputWithAudit));
        if (!string.Equals(expected, proof.InputHash, StringComparison.Ordinal))
            throw new WitnessValidationException("input_hash_mismatch", "inputHash does not match the recorded payload and audit bytes.");
    }

    private static void ValidateCandidatePoolCommitment(DrawProof proof, VerificationDrawInput input)
    {
        var topLevel = proof.CandidatePoolCommitment;
        var context = proof.Context?.CandidatePoolCommitment;

        if (!string.IsNullOrEmpty(topLevel)
            && !string.IsNullOrEmpty(context)
            && !string.Equals(topLevel, context, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "candidate_pool_commitment_mismatch",
                "The proof and its context carry different candidate-pool commitments.");
        }

        var commitment = !string.IsNullOrEmpty(topLevel) ? topLevel : context;
        if (string.IsNullOrEmpty(commitment))
            return;

        var expected = VerificationWireCodec.ComputeCandidatePoolCommitment(input);
        if (!string.Equals(expected, commitment, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "candidate_pool_commitment_mismatch",
                "candidatePoolCommitment does not match the candidate pool recorded in the payload.");
        }
    }

    private static void ValidateAlgorithmSpecification(DrawProof proof, VerificationDrawInput input)
    {
        if (string.IsNullOrEmpty(proof.AlgorithmSpecId) && string.IsNullOrEmpty(proof.AlgorithmSpecHash))
            return;

        if (!VerificationAlgorithmSpecificationRegistry.TryResolve(
                input.Kind,
                input.SamplingMode,
                input.AlgorithmProfile,
                out var specification)
            || !string.Equals(proof.AlgorithmSpecId, specification.Id, StringComparison.Ordinal)
            || !string.Equals(proof.AlgorithmSpecHash, specification.Hash, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_specification_mismatch",
                "algorithmSpecId/algorithmSpecHash do not match the known algorithm specification.");
        }
    }

    private static bool SameWinners(
        IReadOnlyList<VerificationWinner> recorded,
        IReadOnlyList<VerificationWinner> replayed)
    {
        if (recorded.Count != replayed.Count)
            return false;

        return !recorded.Where((winner, index) => winner != replayed[index]).Any();
    }
}
