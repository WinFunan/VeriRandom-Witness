namespace VeriRandom.Witness.Options;

public sealed class WitnessOptions
{
    public const string SectionName = "Witness";

    /// <summary>PFX path. Relative paths are resolved against the application content root.</summary>
    public string KeyPath { get; set; } = "data/keys/witness.pfx";

    /// <summary>SQLite path. Relative paths are resolved against the application content root.</summary>
    public string DatabasePath { get; set; } = "data/witness.db";

    /// <summary>Optional stable key identifier. Empty derives one from the public key.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Development convenience only. Production should provision the key explicitly.</summary>
    public bool AutoGenerateKey { get; set; }

    public long MaxProofBytes { get; set; } = 8 * 1024 * 1024;
}
