using System.Text.Json;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;

namespace NetSteer.Contracts.Agent;

/// <summary>
/// PC 에이전트가 서버에 보내는 상태. 보안 설계에 따라 원래 Wi-Fi 이름, IP 주소, MAC, 어댑터 설명은 넣지 않고
/// 일치한 망 id와 어댑터 종류만 보낸다. 실제 쓰임은 4단계(서버)에서 채운다.
/// </summary>
public sealed record StatusReport
{
    public required string DeviceId { get; init; }
    public required string DeviceName { get; init; }
    public string? WindowsVersion { get; init; }
    public string? AgentVersion { get; init; }
    public long PolicyVersion { get; init; }
    public string? PrimaryNetworkId { get; init; }
    public bool PrimaryManagedByVpn { get; init; }
    public IReadOnlyList<AdapterReport> Adapters { get; init; } = [];
    public IReadOnlyList<RuleReport> Rules { get; init; } = [];
    public IReadOnlyList<string> Errors { get; init; } = [];
    public DriverState DriverState { get; init; }
    public IReadOnlyList<DiagnosticResult> Diagnostics { get; init; } = [];
    public IReadOnlyList<CommandResult> CommandResults { get; init; } = [];
    public DateTimeOffset ReportedAt { get; init; }
}

public sealed record AdapterReport(AdapterKind Kind, string? NetworkId, bool IsUp, bool StrongIdentification);

public sealed record RuleReport(string Rule, RuleState State, string? NetworkId, string? Reason);

public enum DriverState { NotInstalled, Running, Stopped, Failed }

public sealed record DiagnosticResult(string Check, bool Passed, string? Detail);

public sealed record CommandResult(Guid CommandId, bool Succeeded, string? Detail);

/// <summary>체크인 응답: 새 정책과 명령은 서명된 봉투 그대로 내려보내고, PC가 직접 검증한다.</summary>
public sealed record CheckInResponse
{
    public SignedEnvelope? Policy { get; init; }
    public IReadOnlyList<SignedEnvelope> Commands { get; init; } = [];
    public int NextCheckInSeconds { get; init; } = DefaultCheckInSeconds;

    /// <summary>설계: 에이전트는 1분마다 접속한다.</summary>
    public const int DefaultCheckInSeconds = 60;
}

/// <summary>등록 요청. 장치 인증서 없이 보낸다. Csr은 PC가 만든 키로 서명한 PKCS#10(PEM)이다.</summary>
public sealed record EnrollRequest(string Token, string DeviceName, string Csr);

public enum EnrollState { Pending, Approved, Rejected, Revoked }

public sealed record EnrollResponse(Guid DeviceId, EnrollState State);

/// <summary>
/// 승인 여부 확인. 등록 때 보낸 키로 <see cref="EnrollmentProof.Bytes"/>에 서명해, 그 키를 가진 PC만 자기 상태와 인증서를 받는다.
/// </summary>
public sealed record EnrollStatusRequest(Guid DeviceId, DateTimeOffset Timestamp, string Signature);

public sealed record EnrollStatusResponse(EnrollState State)
{
    /// <summary>승인됐을 때 장치 인증서(PEM).</summary>
    public string? Certificate { get; init; }

    /// <summary>장치 인증서를 발급한 서버의 장치 CA 인증서(PEM).</summary>
    public string? IssuerCertificate { get; init; }
}

/// <summary>장치 인증서 갱신. 상호 TLS로 보낸다.</summary>
public sealed record RenewRequest(string Csr);

public sealed record RenewResponse(string Certificate, string IssuerCertificate);

/// <summary>등록 상태 확인에 서명하는 내용. 시각이 들어가 있어 오래된 서명을 다시 쓰지 못한다.</summary>
public static class EnrollmentProof
{
    public static readonly TimeSpan MaxSkew = TimeSpan.FromMinutes(5);

    public static byte[] Bytes(Guid deviceId, DateTimeOffset timestamp) =>
        System.Text.Encoding.UTF8.GetBytes(
            string.Create(System.Globalization.CultureInfo.InvariantCulture, $"netsteer.enroll-status/1\n{deviceId:D}\n{timestamp.ToUniversalTime():O}"));
}

/// <summary>에이전트 메시지용 JSON 설정(설정 파일과 같은 규칙).</summary>
public static class AgentJson
{
    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, ConfigSerializer.Options);

    public static T Parse<T>(string json) =>
        JsonSerializer.Deserialize<T>(json, ConfigSerializer.Options)
        ?? throw new JsonException($"{typeof(T).Name} JSON이 비어 있습니다.");
}
