using VeriRandom.Witness.Security;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Endpoints;

public static class HealthEndpoint
{
    public static IResult Handle(WitnessStore store, ISigningKeyProvider keyProvider)
    {
        try
        {
            store.Ping();
            return Results.Ok(new
            {
                status = "ok",
                keyId = keyProvider.KeyId
            });
        }
        catch (Exception exception)
        {
            return Results.Json(
                new { status = "unhealthy", error = exception.GetType().Name },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    }
}
