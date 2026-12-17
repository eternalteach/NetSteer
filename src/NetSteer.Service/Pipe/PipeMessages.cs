using NetSteer.Contracts.Agent;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service.Pipe;

public enum PipeRequestKind
{
    // 로그인한 사용자 누구나
    Status,
    ReadSettings,
    Preview,
    Diagnose,
    RouteTest,

    // Administrators(관리자 권한으로 실행) 또는 "NetSteer 운영자"만
    Apply,
    Keep,
    Revert,
    Pause,
    Resume,
    ResetToDefaults,
}

public sealed record PipeRequest(PipeRequestKind Kind)
{
    public Guid? ApplyId { get; init; }

    public string? Address { get; init; }

    public static bool Changes(PipeRequestKind kind) => kind >= PipeRequestKind.Apply;
}

public sealed record PipeStatus(
    JournalState State,
    bool Paused,
    CycleOutcome? LastOutcome,
    string? LastReason,
    DateTimeOffset? ConfirmDeadline,
    string? PrimaryNetworkId,
    bool PrimaryManagedByVpn,
    IReadOnlyList<RuleStatus> Rules,
    IReadOnlyList<Issue> Warnings);

public sealed record PipeResponse(bool Ok)
{
    public string? Error { get; init; }

    public Guid? ApplyId { get; init; }

    public PipeStatus? Status { get; init; }

    public IReadOnlyList<string> Changes { get; init; } = [];

    public IReadOnlyList<Issue> Issues { get; init; } = [];

    public IReadOnlyList<DiagnosticResult> Diagnostics { get; init; } = [];

    public RouteTestResult? RouteTest { get; init; }

    /// <summary>합친 설정(관리 모드면 정책 + 로컬 층).</summary>
    public NetSteerConfig? Settings { get; init; }

    /// <summary>정책에서 와서 고칠 수 없는 규칙 이름.</summary>
    public IReadOnlyList<string> LockedRules { get; init; } = [];

    public bool? PauseAllowed { get; init; }

    public static PipeResponse Fail(string error) => new(false) { Error = error };
}

/// <summary>파이프 저편의 호출자. 서비스가 파이프 토큰으로 직접 확인한다.</summary>
public sealed record CallerIdentity(string User, bool IsElevatedAdmin, bool IsOperator)
{
    public bool MayChange => IsElevatedAdmin || IsOperator;
}
