using System.Text.Json;
using Microsoft.Extensions.Options;
using SecRandom.Shared.Models.Verification;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Services;

namespace VeriRandom.Witness.Endpoints;

public static class OwnProofAttestEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext context,
        OwnProofAttestationService service,
        IOptions<WitnessOptions> options,
        CancellationToken cancellationToken)
    {
        context.Response.Headers.CacheControl = "no-store";

        var clientIdText = context.Request.Headers["X-SecRandom-Client-Id"].ToString();
        if (!Guid.TryParse(clientIdText, out var clientId))
        {
            return Results.BadRequest(new
            {
                error = "invalid_client_id",
                detail = "X-SecRandom-Client-Id must be a GUID."
            });
        }

        if (context.Request.ContentLength is long contentLength && contentLength > options.Value.MaxProofBytes)
        {
            return Results.Json(
                new { error = "proof_too_large" },
                statusCode: StatusCodes.Status413PayloadTooLarge);
        }

        OwnProof? own;
        try
        {
            own = await JsonSerializer.DeserializeAsync<OwnProof>(
                    context.Request.Body,
                    WitnessJson.Options,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            return Results.BadRequest(new { error = "invalid_json", detail = exception.Message });
        }

        if (own is null)
            return Results.BadRequest(new { error = "empty_body" });

        try
        {
            var result = await service.AttestAsync(clientId.ToString("D"), own, cancellationToken)
                .ConfigureAwait(false);

            return Results.Ok(new OwnProofAttestationResponse
            {
                Token = result.Token,
                KeyId = result.KeyId,
                Chain = result.Chain
            });
        }
        catch (WitnessValidationException exception)
        {
            return Results.Json(
                new { error = exception.Code, detail = exception.Message },
                statusCode: exception.StatusCode);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            return Results.BadRequest(new { error = "invalid_own_proof", detail = exception.Message });
        }
    }
}
