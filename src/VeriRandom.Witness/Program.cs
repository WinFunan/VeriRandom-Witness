using Microsoft.AspNetCore.Server.IIS;
using VeriRandom.Witness.Contracts;
using VeriRandom.Witness.Endpoints;
using VeriRandom.Witness.Options;
using VeriRandom.Witness.Security;
using VeriRandom.Witness.Services;
using VeriRandom.Witness.Storage;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<WitnessOptions>(
    builder.Configuration.GetSection(WitnessOptions.SectionName));
builder.Services.Configure<ArchiveOptions>(
    builder.Configuration.GetSection(ArchiveOptions.SectionName));

builder.Services.ConfigureHttpJsonOptions(options => WitnessJson.Apply(options.SerializerOptions));

// IIS in-process ignores Kestrel's limit, and Kestrel ignores IIS's. Configure both.
builder.Services.Configure<IISServerOptions>(options =>
{
    options.MaxRequestBodySize = 8 * 1024 * 1024;
});
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 8 * 1024 * 1024;
});

builder.Services.AddSingleton<ISigningKeyProvider, PfxSigningKeyProvider>();
builder.Services.AddSingleton<WitnessStore>();
builder.Services.AddSingleton<StorageUsageStore>();
builder.Services.AddSingleton<IStoragePressureGate, StoragePressureGate>();
builder.Services.AddSingleton<AttestationService>();
builder.Services.AddSingleton<OwnProofAttestationService>();
builder.Services.AddSingleton<OnlineDrawService>();
builder.Services.AddHostedService<R2ArchiveService>();

var app = builder.Build();

// Fail fast: a missing key or an unwritable database must not surface as a request-time 500.
app.Services.GetRequiredService<WitnessStore>().Initialize();
app.Services.GetRequiredService<ISigningKeyProvider>().EnsureReady();

app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async context =>
    {
        var feature = context.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>();
        var logger = context.RequestServices
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger("VeriRandom.Witness");

        logger.LogError(feature?.Error, "Unhandled witness request failure.");

        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsJsonAsync(new { error = "internal_error" });
    });
});

app.MapGet("/", () => Results.Text(
    "VeriRandom Witness\n" +
    "POST /v1/proofs/attest\n" +
    "POST /v1/own-proofs/attest\n" +
    "POST /v1/online-draws\n" +
    "GET  /v1/chains/head\n" +
    "GET  /v1/chains/{clientId}\n" +
    "GET  /v1/storage\n" +
    "GET  /v1/keys\n" +
    "GET  /healthz\n",
    "text/plain; charset=utf-8"));

app.MapGet("/healthz", HealthEndpoint.Handle);
app.MapGet("/v1/keys", KeysEndpoint.Handle);
app.MapPost("/v1/proofs/attest", AttestEndpoint.HandleAsync);
app.MapPost("/v1/own-proofs/attest", OwnProofAttestEndpoint.HandleAsync);
app.MapPost("/v1/online-draws", OnlineDrawEndpoint.HandleAsync);
// Legacy name kept as an alias while clients move to the online-draw wording.
app.MapPost("/v1/notarizations", OnlineDrawEndpoint.HandleAsync);
app.MapGet("/v1/chains/head", ChainEndpoint.HandleByHeaderAsync);
app.MapGet("/v1/chains/{clientId:guid}", ChainEndpoint.HandleByClientIdAsync);
app.MapGet("/v1/storage", StorageEndpoint.Handle);

app.Run();

public partial class Program;
