namespace NetSteer.Core;

public enum IssueSeverity
{
    Warning,
    Error,
}

public enum IssueCode
{
    UnknownNetwork,
    DuplicateId,
    InvalidTarget,
    InvalidValue,
    DriverRequired,
    WeakIdentification,
    ProtectedTarget,
    VpnAdapterChange,
    CatchAllNrpt,
    NoDefaultRoute,
    DomainRouteLimit,
    DomainRouteExcluded,
    LocalRuleOverridden,
    LocalRulesNotAllowed,
    FirewallLocked,
    PausedForVpn,
    BlockedByVpnPolicy,
    AppRouteConflict,

    /// <summary>다른 프로그램(대개 VPN)이 NetSteer 경로를 3회 연속 지워 그 규칙을 멈췄다.</summary>
    RouteFight,

    /// <summary>지금 원격 접속이 쓰는 경로라 자동 재적용에서 건너뛰었다.</summary>
    RemoteSessionProtected,

    /// <summary>도메인 이름 풀이에 실패해 /32 경로 없이 NRPT만 적용했다.</summary>
    ResolveFailed,

    /// <summary>그룹 정책 NRPT가 있어 로컬 NRPT가 쓰이지 않는다.</summary>
    NrptLocked,

    /// <summary>"지정 대역만" 망인데 그 망으로 보내는 대역 규칙이 없다.</summary>
    RangesOnlyUnused,

    /// <summary>다른 망이 모두 끊겨 "지정 대역만" 망이 나머지 트래픽의 마지막 출구가 됐다.</summary>
    RangesOnlyLastExit,

    /// <summary>Windows가 돌려준 어댑터 목록 순서가 NetSteer가 정한 메트릭 순서와 다르다.</summary>
    AdapterOrderMismatch,

    /// <summary>관리 모드인데 확인된 정책이 아직 없어 아무것도 적용하지 않는다.</summary>
    PolicyNotReceived,

    /// <summary>정책에서 온 규칙이라 로컬에서 고칠 수 없다.</summary>
    PolicyRuleLocked,

    /// <summary>관리 모드에서는 PC 설정 대신 로컬 층만 저장할 수 있다.</summary>
    ManagedSettingsLocked,
}

/// <summary>검증·계획·금지 규칙이 내는 한 줄 메시지. Subject는 규칙이나 네트워크 이름.</summary>
public sealed record Issue(IssueCode Code, IssueSeverity Severity, string Subject, string Message)
{
    public static Issue Error(IssueCode code, string subject, string message) => new(code, IssueSeverity.Error, subject, message);

    public static Issue Warning(IssueCode code, string subject, string message) => new(code, IssueSeverity.Warning, subject, message);
}
