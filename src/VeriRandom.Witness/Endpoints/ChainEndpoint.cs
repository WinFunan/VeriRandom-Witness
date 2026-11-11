using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Storage;

namespace VeriRandom.Witness.Endpoints;

public static class ChainEndpoint
{
    public static async Task<IResult> HandleByHeaderAsync(
        HttpContext context,
        WitnessStore store,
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

        return await BuildResponseAsync(clientId, store, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<IResult> HandleByClientIdAsync(
        HttpContext context,
        string clientId,
        WitnessStore store,
        CancellationToken cancellationToken)
    {
        context.Response.Headers.CacheControl = "no-store";

        if (!Guid.TryParse(clientId, out var parsed))
            return Results.BadRequest(new { error = "invalid_client_id" });

        return await BuildResponseAsync(parsed, store, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<IResult> BuildResponseAsync(
        Guid clientId,
        WitnessStore store,
        CancellationToken cancellationToken)
    {
        var heads = await store.GetChainHeadsAsync(clientId.ToString("D"), cancellationToken)
            .ConfigureAwait(false);

        return Results.Ok(new ChainHeadResponse
        {
            ClientId = clientId.ToString("D"),
            Up = Map(heads.Up),
            Own = Map(heads.Own)
        });
    }

    private static ChainHeadInfo? Map(ChainHeadState? state) =>
        state is null
            ? null
            : new ChainHeadInfo
            {
                HeadIndex = state.HeadIndex,
                HeadHash = state.HeadHash,
                Breaks = state.Breaks,
                RetainedFromIndex = state.RetainedFromIndex,
                UpdatedAtUtc = state.UpdatedAtUtc
            };
}
