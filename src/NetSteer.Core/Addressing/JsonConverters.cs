using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetSteer.Core.Addressing;

/// <summary>대역을 "10.0.0.0/8" 같은 문자열로 읽고 쓴다.</summary>
public sealed class IpPrefixJsonConverter : JsonConverter<IpPrefix>
{
    public override IpPrefix Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.GetString();
        return IpPrefix.TryParse(text, out var prefix)
            ? prefix
            : throw new JsonException($"'{text}'은 올바른 CIDR 대역이 아닙니다.");
    }

    public override void Write(Utf8JsonWriter writer, IpPrefix value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStringValue(value.ToString());
    }
}

/// <summary>IP 주소를 문자열로 읽고 쓴다.</summary>
public sealed class IpAddressJsonConverter : JsonConverter<IPAddress>
{
    public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.GetString();
        return IPAddress.TryParse(text, out var address)
            ? address
            : throw new JsonException($"'{text}'은 올바른 IP 주소가 아닙니다.");
    }

    public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);
        writer.WriteStringValue(value.ToString());
    }
}
