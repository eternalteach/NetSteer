namespace NetSteer.Core.Planning;

public enum RuleState
{
    Applied,
    UsingFallback,
    Blocked,
    NetworkDown,
    Disabled,
    DriverRequired,
    PausedForVpn,
    NotPossibleByPolicy,
    WeakIdentification,
    Conflict,
}

public sealed record RuleStatus(string Rule, RuleState State, string? NetworkId, string? Reason);

/// <summary>계획 결과. Refusals가 하나라도 있으면 서비스는 아무것도 적용하지 않는다.</summary>
public sealed record Plan
{
    public DesiredState Desired { get; init; } = DesiredState.Empty;

    public IReadOnlyList<RuleStatus> Rules { get; init; } = [];

    public string? PrimaryNetworkId { get; init; }

    /// <summary>전체 터널 VPN이 기본 경로를 가져가 대표망 메트릭을 건드리지 않는 상태.</summary>
    public bool PrimaryManagedByVpn { get; init; }

    public IReadOnlyList<AdapterMatch> Matches { get; init; } = [];

    public IReadOnlyList<Issue> Warnings { get; init; } = [];

    public IReadOnlyList<Issue> Refusals { get; init; } = [];

    public bool CanApply => Refusals.Count == 0;
}
