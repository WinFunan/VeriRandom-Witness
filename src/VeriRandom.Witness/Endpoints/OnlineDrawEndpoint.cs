using System.Text.Json;
using Microsoft.Extensions.Options;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Services;

namespace VeriRandom.Witness.Endpoints;

public static class OnlineDrawEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext context,
        OnlineDrawService service,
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
                new { error = "request_too_large" },
                statusCode: StatusCodes.Status413PayloadTooLarge);
        }

        OnlineDrawRequest? request;
        try
        {
            request = await JsonSerializer.DeserializeAsync<OnlineDrawRequest>(
                    context.Request.Body,
                    WitnessJson.Options,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            return Results.BadRequest(new { error = "invalid_json", detail = exception.Message });
        }

        if (request is null)
            return Results.BadRequest(new { error = "empty_body" });

        try
        {
            var response = await service.DrawAsync(clientId.ToString("D"), request, cancellationToken)
                .ConfigureAwait(false);
            return Results.Ok(response);
        }
        catch (WitnessValidationException exception)
        {
            return Results.Json(
                new { error = exception.Code, detail = exception.Message },
                statusCode: exception.StatusCode);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            return Results.BadRequest(new { error = "invalid_request", detail = exception.Message });
        }
    }
}
