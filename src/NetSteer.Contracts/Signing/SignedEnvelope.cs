using System.Text.Json;
using NetSteer.Core.Configuration;

namespace NetSteer.Contracts.Signing;

/// <summary>
/// 서명 봉투. Payload는 문서 JSON의 UTF-8 바이트를 base64로 감싼 것이고, Signature는 그 바이트에 대한
/// ECDSA P-256/SHA-256 서명(IEEE P1363, r||s)이다. JSON 정규화가 필요 없다(설계 결정 2026-12-16).
/// </summary>
public sealed record SignedEnvelope(string KeyId, string Alg, string Payload, string Signature)
{
    public const string Es256 = "ES256";

    private static readonly JsonSerializerOptions EnvelopeJson = new(ConfigSerializer.Options);

    public static SignedEnvelope FromJson(string json) =>
        JsonSerializer.Deserialize<SignedEnvelope>(json, EnvelopeJson) ?? throw new JsonException("빈 봉투입니다.");

    public string ToJson() => JsonSerializer.Serialize(this, EnvelopeJson);
}
