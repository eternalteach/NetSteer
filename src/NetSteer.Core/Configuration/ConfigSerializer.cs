using System.Text.Json;
using System.Text.Json.Serialization;
using NetSteer.Core.Addressing;

namespace NetSteer.Core.Configuration;

public static class ConfigSerializer
{
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    public static NetSteerConfig Parse(string json) =>
        JsonSerializer.Deserialize<NetSteerConfig>(json, Options)
        ?? throw new JsonException("설정 파일이 비어 있습니다.");

    public static string Serialize(NetSteerConfig config) => JsonSerializer.Serialize(config, Options);

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        options.Converters.Add(new IpAddressJsonConverter());
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }
}
