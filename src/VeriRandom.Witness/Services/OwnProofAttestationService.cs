using System.Diagnostics;
using System.Text.Json;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Services;

/// <summary>
///     Anchors the fork's reference-only Own chain. The Own proof is not replayed
///     as a draw; it is a signed declaration that the Up proof's seed can be checked
///     against an external beacon. The server verifies its chain node hash and that
///     the referenced Up proof is already anchored under the same client.
/// </summary>
public sealed class OwnProofAttestationService(
    WitnessStore store,
    ISigningKeyProvider keyProvider,
    ILogger<OwnProofAttestationService> logger,
    IStoragePressureGate? pressureGate = null)
{
    private readonly IStoragePressureGate _pressureGate = pressureGate ?? NoopStoragePressureGate.Instance;

    public async Task<OwnAttestResult> AttestAsync(
        string clientId,
        OwnProof own,
        CancellationToken cancellationToken)
    {
        await _pressureGate.WaitAsync(cancellationToken).ConfigureAwait(false);

        var stopwatch = Stopwatch.StartNew();
        ValidateBasic(own);

        var ownChainHash = WitnessOwnChain.ComputeSelfHash(
            own.Chain.Index,
            own.Chain.PrevHash,
            own.Up.ChainIndex,
            own.Up.ChainHash,
            own.Beacon.PulseIndex,
            own.Beacon.Sequence);

        if (!string.Equals(own.Chain.SelfHash, ownChainHash, StringComparison.Ordinal))
        {
            throw new WitnessValidationException(
                "own_chain_hash_mismatch",
                "own.chain.selfHash does not match the submitted Own proof.");
        }

        var result = await store.AttestOwnAsync(
                clientId,
                own,
                ownChainHash,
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
            "Own proof attestation completed. ProofId={ProofId}, ClientId={ClientId}, ChainStatus={ChainStatus}, ElapsedMs={ElapsedMs}",
            own.ProofId,
            clientId,
            result.Status,
            stopwatch.ElapsedMilliseconds);

        return result;
    }

    private static void ValidateBasic(OwnProof own)
    {
        if (own.ProofId == Guid.Empty)
            throw new WitnessValidationException("proof_id_required", "proofId is required.");

        if (!string.Equals(own.Format, OwnProof.FormatId, StringComparison.Ordinal))
            throw new WitnessValidationException("unsupported_own_proof_format", $"Unsupported Own proof format '{own.Format}'.");

        if (own.Up is null || own.Beacon is null || own.Chain is null)
        {
            throw new WitnessValidationException(
                "own_proof_incomplete",
                "own.up, own.beacon and own.chain are required.");
        }

        if (own.Up.ChainIndex <= 0
            || string.IsNullOrWhiteSpace(own.Up.ChainHash)
            || string.IsNullOrWhiteSpace(own.Up.ProofHash))
        {
            throw new WitnessValidationException(
                "own_up_reference_required",
                "own.up.chainIndex, own.up.chainHash and own.up.proofHash are required.");
        }

        if (own.Chain.Index <= 0 || string.IsNullOrWhiteSpace(own.Chain.SelfHash))
        {
            throw new WitnessValidationException(
                "own_chain_required",
                "own.chain.index and own.chain.selfHash are required.");
        }

        if (own.Beacon.PulseIndex < 0 || own.Beacon.Sequence < 0)
        {
            throw new WitnessValidationException(
                "own_beacon_invalid",
                "own.beacon.pulseIndex and own.beacon.sequence must be non-negative.");
        }
    }
}
