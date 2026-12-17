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
}

/// <summary>검증·계획·금지 규칙이 내는 한 줄 메시지. Subject는 규칙이나 네트워크 이름.</summary>
public sealed record Issue(IssueCode Code, IssueSeverity Severity, string Subject, string Message)
{
    public static Issue Error(IssueCode code, string subject, string message) => new(code, IssueSeverity.Error, subject, message);

    public static Issue Warning(IssueCode code, string subject, string message) => new(code, IssueSeverity.Warning, subject, message);
}
