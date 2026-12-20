using NetSteer.Contracts.Agent;
using NetSteer.Core;
using NetSteer.Core.Planning;
using NetSteer.Service;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

public enum TrayIcon
{
    Normal,
    Warning,
    Paused,
    Disconnected,
}

public enum TrayAction
{
    None,

    /// <summary>[다음 순위로 전환].</summary>
    SwitchPrimary,

    /// <summary>[원래 순서로].</summary>
    ClearPrimaryOverride,
}

public sealed record TrayNotification(string Title, string Text, TrayAction Action);

/// <summary>
/// 트레이: 3초마다 상태를 읽어 아이콘을 정하고, 바뀐 것만 알린다. 같은 경고를 3초마다 다시 띄우지 않는다.
/// 알리는 것: 대표망 장애([다음 순위로 전환]), 확인 시간이 지나거나 점검 실패로 되돌림, 새 경고, 서비스 연결 끊김과 회복.
/// </summary>
public sealed class TrayState
{
    private bool _first = true;
    private bool _connected = true;
    private bool _primaryFailing;
    private string? _lastRollback;
    private HashSet<string> _warnings = new(StringComparer.Ordinal);

    public TrayIcon Icon { get; private set; } = TrayIcon.Normal;

    public string Tooltip { get; private set; } = "NetSteer";

    /// <summary>임시 전환 중이면 트레이 메뉴에 [원래 순서로]를 보인다.</summary>
    public bool PrimaryOverridden { get; private set; }

    /// <summary>일시 중지 중이면 트레이 메뉴가 [다시 시작]을 보인다.</summary>
    public bool Paused { get; private set; }

    /// <summary>status가 null이면 서비스에 닿지 못한 것.</summary>
    public IReadOnlyList<TrayNotification> Update(PipeStatus? status)
    {
        var notes = new List<TrayNotification>();
        if (status is null)
        {
            if (_connected)
            {
                notes.Add(new TrayNotification("NetSteer 서비스에 연결할 수 없음", "서비스가 멈췄거나 시작되지 않았습니다. 망 설정은 마지막 상태 그대로입니다.", TrayAction.None));
            }

            _connected = false;
            Icon = TrayIcon.Disconnected;
            Tooltip = "NetSteer: 서비스에 연결할 수 없음";
            return Done(notes);
        }

        if (!_connected && !_first)
        {
            notes.Add(new TrayNotification("NetSteer 서비스에 다시 연결됨", "상태를 다시 보여 줍니다.", TrayAction.None));
        }

        _connected = true;
        var failing = status.Health is { Failing: true };
        if (failing && !_primaryFailing)
        {
            notes.Add(new TrayNotification(
                $"대표망 {status.Health!.NetworkId ?? ""} 응답 없음",
                $"확인 주소에 {status.Health.ConsecutiveFailures}번 연속 연결하지 못했습니다. NetSteer는 스스로 대표망을 바꾸지 않습니다.",
                TrayAction.SwitchPrimary));
        }

        _primaryFailing = failing;

        var rollback = status.LastOutcome == CycleOutcome.RolledBack ? status.LastReason ?? "되돌림" : null;
        if (rollback is not null && rollback != _lastRollback && !_first)
        {
            notes.Add(new TrayNotification("이전 설정으로 되돌렸습니다", rollback, TrayAction.None));
        }

        _lastRollback = rollback;

        var keys = status.Warnings.ToDictionary(Key, w => w, StringComparer.Ordinal);
        foreach (var (key, warning) in keys)
        {
            if (!_warnings.Contains(key) && !_first)
            {
                notes.Add(new TrayNotification("NetSteer 경고", warning.Message, TrayAction.None));
            }
        }

        _warnings = [.. keys.Keys];
        PrimaryOverridden = status.SkippedPrimaries.Count > 0;
        Paused = status.Paused;
        Icon = status.Paused ? TrayIcon.Paused : failing || status.Warnings.Count > 0 || rollback is not null ? TrayIcon.Warning : TrayIcon.Normal;
        Tooltip = status.Paused ? "NetSteer: 일시 중지됨"
            : $"NetSteer: 대표망 {(status.PrimaryManagedByVpn ? "VPN" : status.PrimaryNetworkId ?? "없음")}" + (PrimaryOverridden ? " (임시 전환)" : "");

        // 처음 읽은 상태는 알리지 않는다. 다만 이미 장애인 대표망은 바로 할 일이 있으므로 알린다.
        return Done(_first ? [.. notes.Where(n => n.Action == TrayAction.SwitchPrimary)] : notes);
    }

    private List<TrayNotification> Done(List<TrayNotification> notes)
    {
        _first = false;
        return notes;
    }

    private static string Key(Issue issue) => $"{issue.Code}|{issue.Subject}|{issue.Message}";
}

/// <summary>현황 화면의 어댑터 카드.</summary>
/// <summary>Order는 Windows 어댑터 목록에서의 자리(1부터). 첫 번째 어댑터를 고르는 앱은 1번 어댑터의 IP를 쓴다.</summary>
public sealed record AdapterCard(string Title, string? NetworkId, bool StrongMatch, IReadOnlyList<string> Addresses, string? Gateway, IReadOnlyList<string> Dns, int Ipv4Metric, bool IsPrimary)
{
    public int Order { get; init; }
}

/// <summary>현황 화면.</summary>
public sealed class DashboardViewModel(INetSteerClient client) : ServiceViewModel(client)
{
    private IReadOnlyList<AdapterCard> _cards = [];
    private IReadOnlyList<RuleStatus> _rules = [];
    private string _primary = "";
    private string? _policy;
    private string? _health;
    private PipeStatus? _status;

    public PipeStatus? Status
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public IReadOnlyList<AdapterCard> Cards
    {
        get => _cards;
        private set => Set(ref _cards, value);
    }

    public IReadOnlyList<RuleStatus> Rules
    {
        get => _rules;
        private set => Set(ref _rules, value);
    }

    public string Primary
    {
        get => _primary;
        private set => Set(ref _primary, value);
    }

    public string? Policy
    {
        get => _policy;
        private set => Set(ref _policy, value);
    }

    public string? Health
    {
        get => _health;
        private set => Set(ref _health, value);
    }

    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.Status), cancellationToken).ConfigureAwait(true);
        Status = response?.Status;
        if (Status is not { } s)
        {
            Cards = [];
            Rules = [];
            Primary = "알 수 없음";
            return;
        }

        Cards = [.. s.Adapters.Select((m, i) => ToCard(m, s.PrimaryNetworkId) with { Order = i + 1 })];
        Rules = s.Rules;
        Primary = s.Paused ? "일시 중지됨" : s.PrimaryManagedByVpn ? "VPN이 관리" : s.PrimaryNetworkId ?? "없음";
        if (s.SkippedPrimaries.Count > 0)
        {
            Primary += $" (임시 전환: {string.Join(", ", s.SkippedPrimaries)} 건너뜀)";
        }

        Policy = s.Policy is { } p
            ? $"회사 정책 그룹 {p.Group}, 버전 {p.Version?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "없음"}" + (p.LastResult is null ? "" : $", 마지막 확인: {p.LastResult}")
            : null;
        Health = s.Health is { CheckedAt: not null } h
            ? h.Failing ? $"대표망 응답 없음({h.ConsecutiveFailures}번 연속 실패)" : "대표망 정상"
            : null;
    }

    public static string Describe(RuleState state) => state switch
    {
        RuleState.Applied => "적용됨",
        RuleState.UsingFallback => "대체망 사용 중",
        RuleState.Blocked => "막힘",
        RuleState.NetworkDown => "망 끊김",
        RuleState.Disabled => "꺼짐",
        RuleState.DriverRequired => "드라이버 필요",
        RuleState.PausedForVpn => "VPN 연결 중 멈춤",
        RuleState.NotPossibleByPolicy => "회사 정책으로 불가",
        RuleState.WeakIdentification => "약한 식별로 쓰지 않음",
        RuleState.Conflict => "충돌",
        _ => state.ToString(),
    };

    private static AdapterCard ToCard(AdapterMatch match, string? primary)
    {
        var a = match.Adapter;
        return new AdapterCard(
            a.Ssid is null ? a.Description : $"{a.Description} ({a.Ssid})",
            match.NetworkId,
            match.Strong,
            [.. a.Addresses.Select(x => $"{x.Address}/{x.PrefixLength}")],
            a.Gateways.Count > 0 ? string.Join(", ", a.Gateways) : null,
            [.. a.DnsServers.Select(d => d.ToString())],
            a.Ipv4Metric,
            match.NetworkId is not null && match.NetworkId == primary);
    }
}

/// <summary>경로 테스트 화면.</summary>
public sealed class RouteTestViewModel(INetSteerClient client) : ServiceViewModel(client)
{
    private RouteTestResult? _result;

    public RouteTestResult? Result
    {
        get => _result;
        private set => Set(ref _result, value);
    }

    /// <summary>계획과 Windows가 실제로 고른 어댑터가 다르면 true(다른 프로그램이 경로를 바꿨을 수 있음).</summary>
    public bool Mismatch => Result is { AdapterId: { } planned, Actual: { } actual } && planned != actual.AdapterId;

    public async Task RunAsync(string target, int? port, CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.RouteTest) { Address = target?.Trim(), Port = port }, cancellationToken).ConfigureAwait(true);
        Result = response?.RouteTest;
        Raise(nameof(Mismatch));
        if (Result is { } r)
        {
            Message = (r.Rule is null ? $"규칙 없음, 대표망 {r.NetworkId ?? "(VPN)"}으로 나갑니다." : $"규칙 '{r.Rule}'에 따라 {r.NetworkId}로 나갑니다.")
                + (r.Connected switch { true => " 연결 성공.", false => " 연결 실패.", null => "" })
                + (Mismatch ? " 다만 Windows는 다른 어댑터를 고르고 있습니다." : "");
        }
    }
}

/// <summary>진단 화면.</summary>
public sealed class DiagnosticsViewModel(INetSteerClient client) : ServiceViewModel(client)
{
    private IReadOnlyList<DiagnosticResult> _results = [];

    public IReadOnlyList<DiagnosticResult> Results
    {
        get => _results;
        private set => Set(ref _results, value);
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.Diagnose), cancellationToken).ConfigureAwait(true);
        Results = response?.Diagnostics ?? [];
    }
}
