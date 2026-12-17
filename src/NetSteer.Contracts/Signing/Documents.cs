using System.Text.Json.Serialization;
using NetSteer.Core.Configuration;

namespace NetSteer.Contracts.Signing;

/// <summary>서명 대상 문서. Type은 서명 안에 들어가므로 정책을 명령으로(또는 그 반대로) 바꿔 쓸 수 없다.</summary>
public interface ISignedDocument
{
    string Type { get; }
}

/// <summary>관리자가 그룹에 배포하는 정책. 그룹 ID와 버전이 서명 안에 있다.</summary>
public sealed record PolicyDocument : ISignedDocument
{
    public const string TypeName = "netsteer.policy/1";

    [JsonPropertyOrder(-1)]
    public string Type { get; init; } = TypeName;

    public required string Group { get; init; }

    public required long Version { get; init; }

    public PolicyLocks Locks { get; init; } = new();

    public required NetSteerConfig Settings { get; init; }

    /// <summary>보호 대상에 더할 앱·도메인·대역(정책은 늘리기만 할 수 있다).</summary>
    public ProtectedAdditions Protected { get; init; } = new();

    /// <summary>더는 믿지 않을 서명 키 id. 남은 키로 서명한 "키 교체" 정책으로 배포한다.</summary>
    public IReadOnlyList<string> RevokedKeyIds { get; init; } = [];
}

public sealed record ProtectedAdditions
{
    public IReadOnlyList<string> Apps { get; init; } = [];

    public IReadOnlyList<string> Domains { get; init; } = [];

    public IReadOnlyList<string> Prefixes { get; init; } = [];
}

/// <summary>원격 명령은 이미 PC에 있는 기능 세 가지뿐이다(임의 명령 실행 없음).</summary>
public enum CommandKind
{
    Reapply,
    Diagnose,
    ResetToDefaults,
}

public sealed record RemoteCommand : ISignedDocument
{
    public const string TypeName = "netsteer.command/1";

    /// <summary>서명된 명령의 최대 유효 기간. 기본은 10분.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);

    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(10);

    [JsonPropertyOrder(-1)]
    public string Type { get; init; } = TypeName;

    public required Guid Id { get; init; }

    public required CommandKind Kind { get; init; }

    public required string Group { get; init; }

    public required IReadOnlyList<string> DeviceIds { get; init; }

    public required DateTimeOffset IssuedAt { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }
}
