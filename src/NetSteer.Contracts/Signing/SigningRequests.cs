using System.Text;
using System.Text.Json;
using NetSteer.Core;
using NetSteer.Core.Configuration;

namespace NetSteer.Contracts.Signing;

/// <summary>서명 도구와 정책 편집 창이 서명 전에 함께 쓰는 확인.</summary>
public static class SigningRequests
{
    /// <summary>
    /// 서명본의 본문을 서명 확인 없이 읽는다. 관리자가 자기 이전 서명본과 비교하거나 다시 고칠 때만 쓴다.
    /// PC가 받아들이는지는 SignatureVerifier가 정한다.
    /// </summary>
    public static T ReadPayload<T>(SignedEnvelope envelope, string expectedType)
        where T : class, ISignedDocument
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var payload = Convert.FromBase64String(envelope.Payload);
        var document = JsonSerializer.Deserialize<T>(payload, EnvelopeSigner.PayloadJson) ?? throw new JsonException("빈 본문입니다.");
        return string.Equals(document.Type, expectedType, StringComparison.Ordinal)
            ? document
            : throw new JsonException($"이 파일은 {expectedType}이 아니라 {document.Type}입니다.");
    }

    /// <summary>정책 본문 파일을 읽는다. 서명본(봉투)을 주면 그 본문을 꺼낸다.</summary>
    public static PolicyDocument ReadPolicy(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var parsed = JsonDocument.Parse(json);
        return parsed.RootElement.TryGetProperty("payload", out _) && parsed.RootElement.TryGetProperty("signature", out _)
            ? ReadPayload<PolicyDocument>(SignedEnvelope.FromJson(json), PolicyDocument.TypeName)
            : JsonSerializer.Deserialize<PolicyDocument>(json, ConfigSerializer.Options) ?? throw new JsonException("빈 정책입니다.");
    }

    /// <summary>정책에 서명해도 되는지. 오류가 하나라도 있으면 서명하지 않는다.</summary>
    public static IReadOnlyList<string> CheckPolicy(PolicyDocument next, PolicyDocument? previous, string signingKeyId)
    {
        ArgumentNullException.ThrowIfNull(next);
        var errors = new List<string>();
        if (!string.Equals(next.Type, PolicyDocument.TypeName, StringComparison.Ordinal))
        {
            errors.Add($"정책 종류가 {PolicyDocument.TypeName}이 아닙니다.");
        }

        if (string.IsNullOrWhiteSpace(next.Group))
        {
            errors.Add("그룹이 비어 있습니다.");
        }

        if (next.Version < 1)
        {
            errors.Add("버전은 1 이상이어야 합니다.");
        }

        if (previous is not null)
        {
            if (!string.Equals(previous.Group, next.Group, StringComparison.Ordinal))
            {
                errors.Add($"이전 서명본은 그룹 {previous.Group}, 새 정책은 그룹 {next.Group}입니다. 같은 그룹의 이전 서명본과 비교해야 합니다.");
            }

            if (next.Version <= previous.Version)
            {
                errors.Add($"버전 {next.Version}이 이전 서명본의 버전 {previous.Version}보다 높아야 PC가 받아들입니다.");
            }
        }

        if (next.RevokedKeyIds.Contains(signingKeyId, StringComparer.Ordinal))
        {
            errors.Add("이 정책이 폐기하는 키로는 서명할 수 없습니다. 남은 키로 서명하세요.");
        }

        errors.AddRange(ConfigValidator.Validate(next.Settings).Where(i => i.Severity == IssueSeverity.Error).Select(i => $"설정 오류({i.Subject}): {i.Message}"));
        return errors;
    }

    /// <summary>원격 명령 본문을 만든다. 유효 시간은 1분 이상 24시간 이하.</summary>
    public static RemoteCommand CreateCommand(CommandKind kind, string group, IReadOnlyList<string> deviceIds, DateTimeOffset now, TimeSpan lifetime)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(group);
        ArgumentNullException.ThrowIfNull(deviceIds);
        if (deviceIds.Count == 0 || deviceIds.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("명령을 받을 기기 id가 하나 이상 있어야 합니다.", nameof(deviceIds));
        }

        if (lifetime < TimeSpan.FromMinutes(1) || lifetime > RemoteCommand.MaxLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime), lifetime, "유효 시간은 1분 이상 24시간 이하여야 합니다.");
        }

        return new RemoteCommand
        {
            Id = Guid.NewGuid(),
            Kind = kind,
            Group = group,
            DeviceIds = [.. deviceIds.Distinct(StringComparer.Ordinal)],
            IssuedAt = now,
            ExpiresAt = now + lifetime,
        };
    }

    public static string Describe(RemoteCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        var text = new StringBuilder();
        text.Append(System.Globalization.CultureInfo.InvariantCulture, $"원격 명령 {command.Kind}, 그룹 {command.Group}, 기기 {string.Join(", ", command.DeviceIds)}, ");
        text.Append(System.Globalization.CultureInfo.InvariantCulture, $"{command.IssuedAt:u}부터 {command.ExpiresAt:u}까지");
        return text.ToString();
    }
}
