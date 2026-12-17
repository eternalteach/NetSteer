using NetSteer.Contracts.Agent;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service.Pipe;

/// <summary>JSON에는 이름으로 오가므로 순서를 바꿔도 호환된다. 순서는 권한 구분에만 쓴다.</summary>
public enum PipeRequestKind
{
    // 로그인한 사용자 누구나
    Status,
    ReadSettings,
    Preview,
    PreviewSettings,
    Diagnose,
    RouteTest,
    ListHistory,
    ReadHistory,

    // Administrators(관리자 권한으로 실행) 또는 "NetSteer 운영자"만
    Apply,
    Keep,
    Revert,
    Pause,
    Resume,
    ResetToDefaults,
    ApplySettings,
    SwitchPrimary,
    ClearPrimaryOverride,
}

public sealed record PipeRequest(PipeRequestKind Kind)
{
    public Guid? ApplyId { get; init; }

    /// <summary>RouteTest: IP 주소나 도메인.</summary>
    public string? Address { get; init; }

    /// <summary>RouteTest: 주면 그 포트로 TCP 연결을 해 본다.</summary>
    public int? Port { get; init; }

    /// <summary>PreviewSettings, ApplySettings: 단독 모드의 PC 설정 전체.</summary>
    public NetSteerConfig? Settings { get; init; }

    /// <summary>PreviewSettings, ApplySettings: 관리 모드의 로컬 층.</summary>
    public LocalLayer? Local { get; init; }

    public string? HistoryId { get; init; }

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
    IReadOnlyList<Issue> Warnings)
{
    /// <summary>연결된 어댑터와 일치한 네트워크(현황 카드, "지금 붙어 있는 어댑터로 만들기").</summary>
    public IReadOnlyList<AdapterMatch> Adapters { get; init; } = [];

    public PrimaryHealthState? Health { get; init; }

    /// <summary>[다음 순위로 전환]으로 건너뛰는 대표망.</summary>
    public IReadOnlyList<string> SkippedPrimaries { get; init; } = [];

    /// <summary>관리 모드일 때만.</summary>
    public PolicyState? Policy { get; init; }
}

/// <summary>미리보기의 변경 한 줄. 원격 접속(RDP, SSH)이 쓰는 경로를 건드리면 AffectsRemoteSession.</summary>
public sealed record PipeChange(ChangeKind Kind, string Text, string? Rule, bool AffectsRemoteSession);

public sealed record PipeResponse(bool Ok)
{
    public string? Error { get; init; }

    public Guid? ApplyId { get; init; }

    public CycleOutcome? Outcome { get; init; }

    public PipeStatus? Status { get; init; }

    public IReadOnlyList<PipeChange> Changes { get; init; } = [];

    public IReadOnlyList<Issue> Issues { get; init; } = [];

    public IReadOnlyList<DiagnosticResult> Diagnostics { get; init; } = [];

    public RouteTestResult? RouteTest { get; init; }

    /// <summary>합친 설정(관리 모드면 정책 + 로컬 층).</summary>
    public NetSteerConfig? Settings { get; init; }

    /// <summary>저장된 설정 파일 그대로. 화면은 이것을 고쳐 ApplySettings로 보낸다.</summary>
    public SavedSettings? Saved { get; init; }

    /// <summary>정책에서 와서 고칠 수 없는 규칙 이름.</summary>
    public IReadOnlyList<string> LockedRules { get; init; } = [];

    public bool? PauseAllowed { get; init; }

    public IReadOnlyList<HistoryEntry> History { get; init; } = [];

    public HistoryRecord? HistoryRecord { get; init; }

    public static PipeResponse Fail(string error) => new(false) { Error = error };
}

/// <summary>파이프 저편의 호출자. 서비스가 파이프 토큰으로 직접 확인한다.</summary>
public sealed record CallerIdentity(string User, bool IsElevatedAdmin, bool IsOperator)
{
    public bool MayChange => IsElevatedAdmin || IsOperator;
}
