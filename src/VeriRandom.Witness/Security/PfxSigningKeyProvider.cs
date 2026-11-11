using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using VeriRandom.Witness.Options;

namespace VeriRandom.Witness.Security;

/// <summary>
///     MVP key storage: a P-256 PFX on disk, password supplied through
///     <c>WITNESS_KEY_PASSWORD</c> (preferred) or <c>Witness:KeyPassword</c>.
///     A production deployment can replace this with a non-exportable CNG key in
///     <c>LocalMachine\My</c> without changing the rest of the service.
/// </summary>
public sealed class PfxSigningKeyProvider : ISigningKeyProvider, IDisposable
{
    private const string PasswordEnvironmentVariable = "WITNESS_KEY_PASSWORD";

    private readonly WitnessOptions _options;
    private readonly IWebHostEnvironment _environment;
    private readonly IConfiguration _configuration;
    private readonly ILogger<PfxSigningKeyProvider> _logger;
    private readonly object _gate = new();

    private X509Certificate2? _certificate;
    private ECDsa? _ecdsa;
    private string? _keyId;
    private string? _publicKeySpkiBase64;
    private bool _ready;

    public PfxSigningKeyProvider(
        IOptions<WitnessOptions> options,
        IWebHostEnvironment environment,
        IConfiguration configuration,
        ILogger<PfxSigningKeyProvider> logger)
    {
        _options = options.Value;
        _environment = environment;
        _configuration = configuration;
        _logger = logger;
    }

    public string KeyId => _keyId ?? throw new InvalidOperationException("Signing key has not been loaded.");

    public string PublicKeySpkiBase64 =>
        _publicKeySpkiBase64 ?? throw new InvalidOperationException("Signing key has not been loaded.");

    public void EnsureReady()
    {
        if (_ready)
            return;

        lock (_gate)
        {
            if (_ready)
                return;

            var path = ResolvePath(_options.KeyPath);
            var password = ResolvePassword();

            if (!File.Exists(path))
            {
                if (!_options.AutoGenerateKey)
                {
                    throw new InvalidOperationException(
                        $"Witness signing key not found at '{path}'. " +
                        $"Provision a P-256 PFX there, or set Witness:AutoGenerateKey=true for a development run.");
                }

                GenerateKey(path, password);
            }

            LoadKey(path, password);
            _ready = true;

            _logger.LogInformation(
                "Witness signing key loaded. KeyId={KeyId}, PublicKey={PublicKey}",
                _keyId,
                _publicKeySpkiBase64);
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        EnsureReady();
        lock (_gate)
        {
            return _ecdsa!.SignData(
                data,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _ecdsa?.Dispose();
            _certificate?.Dispose();
            _ecdsa = null;
            _certificate = null;
            _ready = false;
        }
    }

    private string ResolvePath(string configuredPath) =>
        Path.GetFullPath(Path.IsPathRooted(configuredPath)
            ? configuredPath
            : Path.Combine(_environment.ContentRootPath, configuredPath));

    private string ResolvePassword()
    {
        var password = Environment.GetEnvironmentVariable(PasswordEnvironmentVariable);
        if (string.IsNullOrWhiteSpace(password))
            password = _configuration["Witness:KeyPassword"];

        if (string.IsNullOrWhiteSpace(password) || password.Length < 12)
        {
            throw new InvalidOperationException(
                $"Set {PasswordEnvironmentVariable} (at least 12 characters) before starting the witness service. " +
                "The PFX password is intentionally not stored in appsettings.json.");
        }

        return password;
    }

    private void GenerateKey(string path, string password)
    {
        var directory = Path.GetDirectoryName(path)
                        ?? throw new InvalidOperationException($"Cannot resolve key directory for '{path}'.");
        Directory.CreateDirectory(directory);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=VeriRandom Witness",
            ecdsa,
            HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(10));

        var pfx = certificate.Export(X509ContentType.Pfx, password);
        var temporaryPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllBytes(temporaryPath, pfx);
        File.Move(temporaryPath, path);

        _logger.LogWarning(
            "Generated a new witness signing key at {Path}. Back it up; losing it means this key can no longer sign. Public key: {PublicKey}",
            path,
            Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()));
    }

    private void LoadKey(string path, string password)
    {
        var certificate = X509CertificateLoader.LoadPkcs12FromFile(
            path,
            password,
            X509KeyStorageFlags.EphemeralKeySet);

        var ecdsa = certificate.GetECDsaPrivateKey()
                    ?? throw new InvalidOperationException(
                        $"The PFX at '{path}' does not contain an ECDSA private key.");

        if (ecdsa.KeySize != 256)
        {
            ecdsa.Dispose();
            certificate.Dispose();
            throw new InvalidOperationException(
                $"The witness signing key must be ECDSA P-256; found {ecdsa.KeySize} bits.");
        }

        var spki = ecdsa.ExportSubjectPublicKeyInfo();

        _certificate = certificate;
        _ecdsa = ecdsa;
        _publicKeySpkiBase64 = Convert.ToBase64String(spki);
        _keyId = string.IsNullOrWhiteSpace(_options.KeyId)
            ? "p256-" + Convert.ToHexString(SHA256.HashData(spki))[..16].ToLowerInvariant()
            : _options.KeyId;
    }
}
