using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecRandom.Core.Models.Verification;
using SecRandom.Core.Services.Verification;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

/// <summary>
///     Server-side "online draw" flow: the service locks a zero-seed request, generates its own
///     CSPRNG entropy, computes the winners, and returns an OnlineWitnessed proof plus the signed
///     lock and result receipts.
/// </summary>
/// <remarks>
///     Only the service's local CSPRNG is accepted. External beacon entropy is deliberately not
///     fetched here: a client that wants a public beacon can fetch and verify it itself, and this
///     endpoint must not become a second, unverifiable entropy authority.
///     The lock row (including the server nonce and ticket) is committed before the draw runs. A
///     crash after the lock therefore resumes the same draw instead of choosing new entropy.
/// </remarks>
public sealed class OnlineDrawService(
    WitnessStore store,
    ISigningKeyProvider keyProvider,
    ILogger<OnlineDrawService> logger,
    IStoragePressureGate? pressureGate = null)
{
    private const string LocalCsprng = "server-csprng";

    // The client hashes the context with Web defaults plus the kebab-case enum converter, without
    // the witness token writer's null-omission policy. Keep this exact shape for ContextHash.
    private static readonly JsonSerializerOptions ClientContextJsonOptions = CreateClientContextJsonOptions();
    private readonly IStoragePressureGate _pressureGate = pressureGate ?? NoopStoragePressureGate.Instance;

    public async Task<OnlineDrawResponse> DrawAsync(
        string clientId,
        OnlineDrawRequest request,
        CancellationToken cancellationToken)
    {
        await _pressureGate.WaitAsync(cancellationToken).ConfigureAwait(false);

        var decoded = Validate(request);
        var existing = await store.GetOnlineDrawAsync(request.ProofId, cancellationToken).ConfigureAwait(false);
        if (existing is not null)
        {
            EnsureSameRequest(existing, clientId, decoded);
            return IsCompleted(existing)
                ? ToResponse(existing)
                : await CompleteAsync(existing, decoded, cancellationToken).ConfigureAwait(false);
        }

        var now = DateTimeOffset.UtcNow;
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var record = new OnlineDrawRecord(
            request.ProofId,
            clientId,
            "locked",
            decoded.RequestHash,
            decoded.InputHash,
            decoded.AuditHash,
            request.ClientNonce,
            Base64Url.Encode(serverNonce),
            Guid.NewGuid().ToString("N"),
            Base64Url.Encode(decoded.ZeroSeedRequest),
            Base64Url.Encode(decoded.AuditPayload),
            decoded.ContextJson,
            decoded.AlgorithmId,
            decoded.AlgorithmEngineVersion,
            decoded.AlgorithmSpecId,
            decoded.AlgorithmSpecHash,
            decoded.CandidatePoolCommitment,
            decoded.RosterDigest,
            request.ParentProofId,
            now.ToString("O"),
            null,
            null,
            null,
            null);

        var begun = await store.BeginOnlineDrawAsync(record, cancellationToken).ConfigureAwait(false);
        EnsureSameRequest(begun, clientId, decoded);
        if (IsCompleted(begun))
            return ToResponse(begun);

        var response = await CompleteAsync(begun, decoded, cancellationToken).ConfigureAwait(false);
        logger.LogInformation(
            "Online draw completed. ProofId={ProofId}, ClientId={ClientId}, TicketId={TicketId}, EntropySource={EntropySource}",
            request.ProofId,
            clientId,
            begun.TicketId,
            LocalCsprng);
        return response;
    }

    private async Task<OnlineDrawResponse> CompleteAsync(
        OnlineDrawRecord record,
        DecodedRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(record.LockReceipt) || string.IsNullOrWhiteSpace(record.Receipt))
        {
            var stopwatch = Stopwatch.StartNew();
            var serverNonce = Base64Url.Decode(record.ServerNonce);
            var clientNonce = Base64Url.Decode(record.ClientNonce);
            var inputHash = Base64Url.Decode(record.InputHash);
            var seed = VerificationSeedDerivation.DeriveOnline(
                inputHash,
                record.TicketId,
                clientNonce,
                serverNonce);

            VerificationKernelResult result;
            try
            {
                result = new ManagedVerificationKernel().Draw(request.Input, seed);
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
            {
                throw new WitnessValidationException(
                    "replay_unsupported",
                    "The locked input cannot be drawn by this witness: " + exception.Message);
            }

            // An OnlineWitnessed payload carries a zero seed; the entropy is committed by the signed
            // lock receipt and re-derived by the client. The response frame still records the winners.
            var payload = VerificationWireCodec.EncodeProofPayload(request.Input, new byte[32], result.Winners);
            var createdAt = TryParseTimestamp(record.CreatedAt);
            var lockToken = Sign(new OnlineDrawLockReceipt
            {
                ProofId = record.ProofId,
                ParentProofId = record.ParentProofId,
                TicketId = record.TicketId,
                InputHash = record.InputHash,
                RequestHash = record.RequestHash,
                AuditPayloadHash = record.AuditHash,
                CandidatePoolCommitment = record.CandidatePoolCommitment ?? string.Empty,
                RosterDigest = record.RosterDigest ?? string.Empty,
                ContextHash = HashUtf8(record.ContextJson ?? "null"),
                AlgorithmSpecId = record.AlgorithmSpecId ?? string.Empty,
                AlgorithmSpecHash = record.AlgorithmSpecHash ?? string.Empty,
                AlgorithmEngineVersion = record.AlgorithmEngineVersion,
                AlgorithmId = record.AlgorithmId,
                ClientNonce = record.ClientNonce,
                ServerNonce = record.ServerNonce,
                LockedAtUtc = createdAt,
                KeyId = keyProvider.KeyId,
                Role = "server-notary-lock"
            });

            var proof = new DrawProof
            {
                Format = DrawProof.FormatV3,
                ProofId = record.ProofId,
                ParentProofId = record.ParentProofId,
                Mode = VerificationProofMode.OnlineWitnessed,
                CreatedAtUtc = createdAt,
                AlgorithmId = record.AlgorithmId,
                AlgorithmEngineVersion = record.AlgorithmEngineVersion,
                AlgorithmSpecId = record.AlgorithmSpecId,
                AlgorithmSpecHash = record.AlgorithmSpecHash,
                CandidatePoolCommitment = record.CandidatePoolCommitment,
                InputHash = record.InputHash,
                Payload = Base64Url.Encode(payload),
                AuditPayload = record.AuditPayload,
                Context = request.Context,
                Result = new DrawProofResult
                {
                    WinnerRecordIds = result.Winners.Select(winner => winner.RecordId).ToArray()
                },
                Witness = new DrawProofWitness
                {
                    Challenge = lockToken,
                    KeyId = keyProvider.KeyId
                }
            };

            var proofHash = AttestedProofHash.Compute(proof);
            var receiptToken = Sign(new WitnessReceipt
            {
                ProofId = proof.ProofId,
                InputHash = proof.InputHash,
                PayloadHash = AttestedProofHash.ComputeSha256Base64Url(payload),
                AuditPayloadHash = record.AuditHash,
                ProofHash = proofHash,
                LockReceiptHash = HashUtf8(lockToken),
                CandidatePoolCommitment = record.CandidatePoolCommitment,
                RosterDigest = record.RosterDigest,
                AlgorithmSpecId = record.AlgorithmSpecId,
                AlgorithmSpecHash = record.AlgorithmSpecHash,
                ClientNonce = record.ClientNonce,
                ServerNonce = record.ServerNonce,
                Mode = VerificationProofMode.OnlineWitnessed,
                KeyId = keyProvider.KeyId,
                AttestedAtUtc = DateTimeOffset.UtcNow,
                Role = "server-notary"
            });

            proof = proof with
            {
                Witness = new DrawProofWitness
                {
                    Challenge = lockToken,
                    Receipt = receiptToken,
                    KeyId = keyProvider.KeyId
                }
            };

            var proofJson = JsonSerializer.Serialize(proof, WitnessJson.Options);
            var completed = await store.CompleteOnlineDrawAsync(
                    record.ProofId,
                    proofJson,
                    lockToken,
                    receiptToken,
                    cancellationToken)
                .ConfigureAwait(false);

            stopwatch.Stop();
            logger.LogInformation(
                "Online draw computed. ProofId={ProofId}, TicketId={TicketId}, ElapsedMs={ElapsedMs}",
                record.ProofId,
                record.TicketId,
                stopwatch.ElapsedMilliseconds);
            return ToResponse(completed);
        }

        return ToResponse(record);
    }

    private OnlineDrawResponse ToResponse(OnlineDrawRecord record)
    {
        if (string.IsNullOrWhiteSpace(record.ProofJson))
            throw new InvalidOperationException($"Online draw '{record.ProofId:D}' is completed without a proof.");

        var proof = JsonSerializer.Deserialize<DrawProof>(record.ProofJson, WitnessJson.Options)
                    ?? throw new InvalidOperationException($"Online draw '{record.ProofId:D}' has an unreadable proof.");
        var seed = VerificationSeedDerivation.DeriveOnline(
            Base64Url.Decode(record.InputHash),
            record.TicketId,
            Base64Url.Decode(record.ClientNonce),
            Base64Url.Decode(record.ServerNonce));
        return new OnlineDrawResponse
        {
            Proof = proof,
            TicketId = record.TicketId,
            KeyId = keyProvider.KeyId,
            Entropy = record.ServerNonce,
            Seed = Base64Url.Encode(seed),
            EntropySource = LocalCsprng
        };
    }

    private static bool IsCompleted(OnlineDrawRecord record) =>
        string.Equals(record.Status, "completed", StringComparison.Ordinal);

    private static void EnsureSameRequest(
        OnlineDrawRecord existing,
        string clientId,
        DecodedRequest request)
    {
        if (!string.Equals(existing.ClientId, clientId, StringComparison.Ordinal)
            || existing.ParentProofId != request.ParentProofId
            || !string.Equals(existing.RequestHash, request.RequestHash, StringComparison.Ordinal)
            || !string.Equals(existing.InputHash, request.InputHash, StringComparison.Ordinal)
            || !string.Equals(existing.AuditHash, request.AuditHash, StringComparison.Ordinal)
            || !string.Equals(existing.ClientNonce, request.ClientNonceText, StringComparison.Ordinal)
            || !string.Equals(existing.ContextJson, request.ContextJson, StringComparison.Ordinal)
            || !string.Equals(existing.AlgorithmId, request.AlgorithmId, StringComparison.Ordinal)
            || !string.Equals(existing.AlgorithmEngineVersion, request.AlgorithmEngineVersion, StringComparison.Ordinal)
            || !string.Equals(existing.AlgorithmSpecId, request.AlgorithmSpecId, StringComparison.Ordinal)
            || !string.Equals(existing.AlgorithmSpecHash, request.AlgorithmSpecHash, StringComparison.Ordinal)
            || !string.Equals(existing.CandidatePoolCommitment, request.CandidatePoolCommitment, StringComparison.Ordinal)
            || !string.Equals(existing.RosterDigest, request.RosterDigest, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "proof_id_conflict",
                "This ProofId is already locked to a different online draw request.",
                409);
        }
    }

    private static DecodedRequest Validate(OnlineDrawRequest request)
    {
        if (request.ProofId == Guid.Empty)
            throw new WitnessValidationException("proof_id_required", "proofId is required.");

        var entropySource = string.IsNullOrWhiteSpace(request.EntropySource)
            ? LocalCsprng
            : request.EntropySource;
        if (!string.Equals(entropySource, LocalCsprng, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "entropy_source_not_supported",
                "Online draws use only the service-local CSPRNG. Fetch and verify beacon entropy on the client.");
        }

        if (request.Context is null)
        {
            throw new WitnessValidationException(
                "context_required",
                "context is required for an online draw.");
        }

        if (string.IsNullOrWhiteSpace(request.ZeroSeedRequest)
            || string.IsNullOrWhiteSpace(request.AuditPayload)
            || string.IsNullOrWhiteSpace(request.ClientNonce)
            || string.IsNullOrWhiteSpace(request.AlgorithmSpecId)
            || string.IsNullOrWhiteSpace(request.AlgorithmSpecHash)
            || string.IsNullOrWhiteSpace(request.AlgorithmEngineVersion)
            || string.IsNullOrWhiteSpace(request.AlgorithmId)
            || string.IsNullOrWhiteSpace(request.CandidatePoolCommitment))
        {
            throw new WitnessValidationException(
                "online_request_fields_required",
                "zeroSeedRequest, auditPayload, clientNonce, algorithm fields and candidatePoolCommitment are required.");
        }

        byte[] zeroSeedRequest;
        byte[] auditPayload;
        byte[] clientNonce;
        try
        {
            zeroSeedRequest = Base64Url.Decode(request.ZeroSeedRequest);
            auditPayload = Base64Url.Decode(request.AuditPayload);
            clientNonce = Base64Url.Decode(request.ClientNonce);
        }
        catch (FormatException)
        {
            throw new WitnessValidationException("invalid_base64url", "Request fields must be base64url.");
        }

        if (clientNonce.Length != 32)
            throw new WitnessValidationException("client_nonce_invalid", "clientNonce must be 32 bytes.");
        if (auditPayload.Length == 0)
            throw new WitnessValidationException("empty_payload", "auditPayload is required.");

        if (!VerificationWireCodec.TryDecodeDrawRequest(
                zeroSeedRequest,
                out var decodedInput,
                out var zeroSeed,
                out var requestLength)
            || requestLength != zeroSeedRequest.Length)
        {
            throw new WitnessValidationException("payload_undecodable", "zeroSeedRequest is not a single draw request frame.");
        }

        if (zeroSeed.Any(value => value != 0))
            throw new WitnessValidationException("seed_not_zero", "An online draw request must carry a zero seed.");

        if (decodedInput.Count <= 0
            || decodedInput.Candidates.Count == 0
            || decodedInput.Count > decodedInput.Candidates.Count)
        {
            throw new WitnessValidationException(
                "invalid_draw_counts",
                "The locked request must ask for at least one winner from a non-empty candidate pool.");
        }

        if (decodedInput.SamplingMode == VerificationSamplingMode.SequentialOrder)
        {
            throw new WitnessValidationException(
                "online_orchestrated_not_supported",
                "Sequential-order orchestration consumes no CSPRNG entropy and is not an online draw.");
        }

        var input = CloneWithAudit(decodedInput, auditPayload);
        var canonicalRequest = VerificationWireCodec.EncodeDrawRequest(input, new byte[32]);
        if (!CryptographicOperations.FixedTimeEquals(canonicalRequest, zeroSeedRequest))
        {
            throw new WitnessValidationException(
                "request_not_canonical",
                "zeroSeedRequest is not the canonical encoding of its decoded input.");
        }

        var expectedInputHash = Base64Url.Encode(VerificationWireCodec.ComputeInputHash(input));
        if (!string.Equals(expectedInputHash, request.InputHash, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "input_hash_mismatch",
                "inputHash does not match the locked request and audit bytes.");
        }

        var requiredEngine = VerificationWireCodec.GetFormalEngineVersion(input.SamplingMode);
        if (!string.Equals(requiredEngine, request.AlgorithmEngineVersion, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_engine_mismatch",
                $"Online sampling mode {input.SamplingMode} requires engine version {requiredEngine}.");
        }

        var profileId = VerificationWireCodec.GetAlgorithmId(input.AlgorithmProfile);
        var samplerId = VerificationWireCodec.GetAlgorithmId(input.SamplingMode);
        if (!string.Equals(request.AlgorithmId, profileId, StringComparison.Ordinal)
            && !string.Equals(request.AlgorithmId, samplerId, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_id_mismatch",
                "algorithmId does not match the sampling mode recorded in zeroSeedRequest.");
        }

        if (!VerificationAlgorithmSpecificationRegistry.TryResolve(
                input.Kind,
                input.SamplingMode,
                input.AlgorithmProfile,
                out var specification)
            || !string.Equals(request.AlgorithmSpecId, specification.Id, StringComparison.Ordinal)
            || !string.Equals(request.AlgorithmSpecHash, specification.Hash, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "algorithm_specification_mismatch",
                "algorithmSpecId/algorithmSpecHash do not match the known algorithm specification.");
        }

        var candidatePoolCommitment = VerificationWireCodec.ComputeCandidatePoolCommitment(input);
        if (!string.Equals(request.CandidatePoolCommitment, candidatePoolCommitment, StringComparison.Ordinal)
            || !string.Equals(request.Context.CandidatePoolCommitment, candidatePoolCommitment, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "candidate_pool_commitment_mismatch",
                "candidatePoolCommitment does not match the locked pool and the signed context.");
        }

        if (request.Context.RequestedCount != input.Count)
        {
            throw new WitnessValidationException(
                "context_requested_count_mismatch",
                "context.requestedCount does not match the locked request.");
        }

        if (!string.Equals(
                request.RosterDigest,
                request.Context.Roster?.Digest ?? string.Empty,
                StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "roster_digest_mismatch",
                "rosterDigest does not match the signed context.");
        }

        var contextJson = JsonSerializer.Serialize(request.Context, ClientContextJsonOptions);
        return new DecodedRequest(
            input,
            zeroSeedRequest,
            auditPayload,
            clientNonce,
            request.Context,
            contextJson,
            HashBytes(zeroSeedRequest),
            HashBytes(auditPayload),
            request.InputHash,
            request.AlgorithmId,
            request.AlgorithmEngineVersion,
            request.AlgorithmSpecId,
            request.AlgorithmSpecHash,
            candidatePoolCommitment,
            request.RosterDigest,
            request.ClientNonce,
            request.ParentProofId);
    }

    private static VerificationDrawInput CloneWithAudit(VerificationDrawInput input, byte[] auditPayload) =>
        new()
        {
            Kind = input.Kind,
            SamplingMode = input.SamplingMode,
            AlgorithmProfile = input.AlgorithmProfile,
            Count = input.Count,
            Candidates = input.Candidates,
            AuditPayload = auditPayload,
            GateEvidence = input.GateEvidence,
            DrawModeToken = input.DrawModeToken,
            HistoryScope = input.HistoryScope,
            OrchestrationRound = input.OrchestrationRound,
            OrchestrationRoundCount = input.OrchestrationRoundCount,
            ExcludedCandidateCount = input.ExcludedCandidateCount
        };

    private static JsonSerializerOptions CreateClientContextJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower));
        return options;
    }

    private string Sign<T>(T payload)
    {
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload, WitnessJson.Options);
        var signature = keyProvider.Sign(payloadBytes);
        return Base64Url.Encode(payloadBytes) + "." + Base64Url.Encode(signature);
    }

    private static string HashBytes(ReadOnlySpan<byte> bytes) =>
        Base64Url.Encode(SHA256.HashData(bytes));

    private static string HashUtf8(string value) =>
        HashBytes(Encoding.UTF8.GetBytes(value));

    private static DateTimeOffset TryParseTimestamp(string value) =>
        DateTimeOffset.TryParse(
            value,
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind,
            out var parsed)
            ? parsed
            : DateTimeOffset.UtcNow;

    private sealed record DecodedRequest(
        VerificationDrawInput Input,
        byte[] ZeroSeedRequest,
        byte[] AuditPayload,
        byte[] ClientNonce,
        DrawProofContext Context,
        string ContextJson,
        string RequestHash,
        string AuditHash,
        string InputHash,
        string AlgorithmId,
        string AlgorithmEngineVersion,
        string AlgorithmSpecId,
        string AlgorithmSpecHash,
        string CandidatePoolCommitment,
        string RosterDigest,
        string ClientNonceText,
        Guid? ParentProofId);
}
