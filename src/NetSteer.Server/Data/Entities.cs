using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;

namespace NetSteer.Server.Data;

/// <summary>정책을 같이 받는 PC 묶음. Id는 서명된 정책 안의 그룹 ID와 같다.</summary>
public sealed class DeviceGroup
{
    public required string Id { get; set; }

    public required string Name { get; set; }

    public string? Description { get; set; }
}

/// <summary>
/// 등록된 PC. 서버는 "어떻게 설정됐는지"만 저장한다: 원래 Wi-Fi 이름, IP 주소, 접속한 사이트, 트래픽은 받지도 저장하지도 않는다.
/// </summary>
public sealed class Device
{
    public Guid Id { get; set; }

    public required string GroupId { get; set; }

    public required string Name { get; set; }

    public EnrollState State { get; set; }

    public DateTimeOffset EnrolledAt { get; set; }

    public Guid? EnrollmentTokenId { get; set; }

    public string? DecidedBy { get; set; }

    public DateTimeOffset? DecidedAt { get; set; }

    /// <summary>등록 때 PC가 보낸 공개 키(SubjectPublicKeyInfo, base64). 개인 키는 PC 밖으로 나오지 않는다.</summary>
    public required string PublicKeySpki { get; set; }

    /// <summary>지금 쓰는 장치 인증서(PEM).</summary>
    public string? CertificatePem { get; set; }

    public string? CertificateSerial { get; set; }

    public DateTimeOffset? CertificateExpiresAt { get; set; }

    /// <summary>갱신 전 인증서. 새 인증서가 처음 쓰이면 지운다.</summary>
    public string? PreviousCertificateSerial { get; set; }

    /// <summary>시범 PC: 새 정책을 그룹의 다른 PC보다 먼저 받는다(결정 2026-12-17).</summary>
    public bool Pilot { get; set; }

    public DateTimeOffset? LastSeenAt { get; set; }

    public long PolicyVersion { get; set; }

    /// <summary>마지막 상태 보고(StatusReport JSON). 목록 화면용.</summary>
    public string? LatestReportJson { get; set; }
}

/// <summary>바뀐 상태 보고만 한 줄씩 남긴다. 90일 뒤 지운다.</summary>
public sealed class DeviceStatusRecord
{
    public long Id { get; set; }

    public Guid DeviceId { get; set; }

    public DateTimeOffset ReceivedAt { get; set; }

    public required string ReportJson { get; set; }

    /// <summary>보고 시각을 뺀 내용의 해시. 같은 내용이면 새 줄을 만들지 않는다.</summary>
    public required string ContentHash { get; set; }
}

/// <summary>등록 토큰. 원문은 만든 직후 한 번만 보여주고, 서버에는 해시만 남긴다.</summary>
public sealed class EnrollmentToken
{
    public Guid Id { get; set; }

    public required string GroupId { get; set; }

    public required string Hash { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public required string CreatedBy { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public int UsesLeft { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>관리자 PC의 정책·명령 서명 공개 키. 서버는 이 키로 올라온 서명본을 확인만 한다.</summary>
public sealed class AdminSigningKey
{
    public required string KeyId { get; set; }

    public required string Name { get; set; }

    public required string PublicKeySpki { get; set; }

    public required string AddedBy { get; set; }

    public DateTimeOffset AddedAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>[배포 준비]가 만든 서명할 내용. 그룹마다 하나.</summary>
public sealed class PolicyDraft
{
    public required string GroupId { get; set; }

    public long Version { get; set; }

    /// <summary>서명할 바이트 그대로(PolicyDocument, 서명 형식 JSON).</summary>
    public required string PayloadJson { get; set; }

    public required string PreparedBy { get; set; }

    public DateTimeOffset PreparedAt { get; set; }
}

public enum ReleaseStage
{
    /// <summary>시범 PC만 받는다.</summary>
    Pilot,

    /// <summary>그룹의 모든 PC가 받는다.</summary>
    All,
}

/// <summary>확인을 마친 서명된 정책. 서버는 봉투를 바꾸지 않고 그대로 내려보낸다.</summary>
public sealed class PolicyRelease
{
    public long Id { get; set; }

    public required string GroupId { get; set; }

    public long Version { get; set; }

    public required string EnvelopeJson { get; set; }

    public required string KeyId { get; set; }

    public ReleaseStage Stage { get; set; }

    public required string DeployedBy { get; set; }

    public DateTimeOffset DeployedAt { get; set; }

    public DateTimeOffset? PromotedAt { get; set; }

    public string? PromotedBy { get; set; }
}

/// <summary>확인을 마친 서명된 원격 명령.</summary>
public sealed class PendingCommand
{
    public Guid Id { get; set; }

    public required string GroupId { get; set; }

    public CommandKind Kind { get; set; }

    public required string EnvelopeJson { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public required string CreatedBy { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public List<CommandTarget> Targets { get; set; } = [];
}

public sealed class CommandTarget
{
    public Guid CommandId { get; set; }

    public Guid DeviceId { get; set; }

    public DateTimeOffset? DeliveredAt { get; set; }

    public bool? Succeeded { get; set; }

    public string? Detail { get; set; }

    public DateTimeOffset? ReportedAt { get; set; }
}

/// <summary>누가 언제 무엇을 했는지. 자동으로 지우지 않는다.</summary>
public sealed class AuditEntry
{
    public long Id { get; set; }

    public DateTimeOffset At { get; set; }

    public required string User { get; set; }

    public required string Action { get; set; }

    public required string Target { get; set; }

    public string? Detail { get; set; }
}
