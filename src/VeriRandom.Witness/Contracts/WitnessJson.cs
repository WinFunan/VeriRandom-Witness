using System.Text.Json;
using System.Text.Json.Serialization;

namespace VeriRandom.Witness.Contracts;

/// <summary>
///     The client uses <see cref="JsonSerializerDefaults.Web" /> plus a kebab-case enum converter.
///     Receipt tokens must keep that shape, otherwise every client-side binding check fails.
/// </summary>
public static class WitnessJson
{
    public static readonly JsonSerializerOptions Options = Create();

    public static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        Apply(options);
        return options;
    }

    public static void Apply(JsonSerializerOptions options)
    {
        options.PropertyNameCaseInsensitive = true;
        options.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
        options.MaxDepth = 64;
        options.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower));
    }
}
