using NetSteer.Core.Configuration;
using NetSteer.Platform;
using NetSteer.Service;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

/// <summary>네트워크·규칙·대표망 화면이 묶는 편집 묶음. 설정 창과 정책 편집 창이 같은 화면을 쓴다.</summary>
public interface ISettingsEditor
{
    NetworksViewModel Networks { get; }

    RulesViewModel Rules { get; }

    PrimaryViewModel Primary { get; }

    RuleEditor RuleEditor { get; }

    NetworkEditor NetworkEditor { get; }

    IReadOnlyList<string> NetworkIds { get; }

    void EditRule(RuleRow? row);

    bool SaveRule();

    bool RemoveRule(string name);

    void EditNetwork(NetworkRow? row);

    void NetworkFromAdapter(NetSteer.Core.Host.AdapterState adapter);

    bool SaveNetwork();

    bool RemoveNetwork(string id);
}

/// <summary>설정 프로그램 창 하나와 트레이가 함께 쓰는 화면 모델 묶음. 모든 변경은 미리보기 후 파이프로 서비스에 맡긴다.</summary>
public sealed class MainViewModel : ServiceViewModel, ISettingsEditor
{
    public MainViewModel(INetSteerClient client, TimeProvider time)
        : base(client)
    {
        ArgumentNullException.ThrowIfNull(time);
        Countdown = new ConfirmCountdown(client, time);
        Dashboard = new DashboardViewModel(client);
        Networks = new NetworksViewModel(Draft);
        Rules = new RulesViewModel(Draft);
        Primary = new PrimaryViewModel(Draft);
        RouteTest = new RouteTestViewModel(client);
        Preview = new PreviewViewModel(client, Draft, Countdown);
        Diagnostics = new DiagnosticsViewModel(client);
        NetworkEditor.Load(null);
        RuleEditor.Load(null);
    }

    public SettingsDraft Draft { get; } = new();

    public DashboardViewModel Dashboard { get; }

    public NetworksViewModel Networks { get; }

    public RulesViewModel Rules { get; }

    public PrimaryViewModel Primary { get; }

    public RouteTestViewModel RouteTest { get; }

    public PreviewViewModel Preview { get; }

    public DiagnosticsViewModel Diagnostics { get; }

    public ConfirmCountdown Countdown { get; }

    public TrayState Tray { get; } = new();

    public RuleEditor RuleEditor { get; } = new();

    public NetworkEditor NetworkEditor { get; } = new();

    /// <summary>규칙의 [보낼 네트워크] 목록.</summary>
    public IReadOnlyList<string> NetworkIds => [.. Draft.Combined.Networks.Select(n => n.Id)];

    /// <summary>저장된 설정과 현황을 다시 읽는다. 고치던 내용은 버린다.</summary>
    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        var read = await CallAsync(new PipeRequest(PipeRequestKind.ReadSettings), cancellationToken).ConfigureAwait(true);
        if (read is { Ok: true })
        {
            Draft.Load(read);
        }

        await Dashboard.RefreshAsync(cancellationToken).ConfigureAwait(true);
        var adapters = Dashboard.Status?.Adapters.Select(a => a.Adapter).ToList() ?? [];
        Networks.Adapters = adapters;
        NetworkEditor.Adapters = adapters;
        RaiseSettings();
    }

    /// <summary>트레이 타이머(3초)가 부른다. 바뀐 것만 알림으로 돌려준다.</summary>
    public async Task<IReadOnlyList<TrayNotification>> PollAsync(CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.Status), cancellationToken).ConfigureAwait(true);
        return Tray.Update(response?.Status);
    }

    /// <summary>트레이 알림의 [다음 순위로 전환]과 [원래 순서로]. 저장된 순서는 그대로 둔다.</summary>
    public async Task RunTrayActionAsync(TrayAction action, CancellationToken cancellationToken)
    {
        var kind = action switch
        {
            TrayAction.SwitchPrimary => PipeRequestKind.SwitchPrimary,
            TrayAction.ClearPrimaryOverride => PipeRequestKind.ClearPrimaryOverride,
            _ => (PipeRequestKind?)null,
        };
        if (kind is { } k)
        {
            var response = await CallAsync(new PipeRequest(k), cancellationToken).ConfigureAwait(true);
            if (response is { Ok: true })
            {
                Message = action == TrayAction.SwitchPrimary ? "다음 순위 망을 대표망으로 쓰고 있습니다. [원래 순서로]를 누를 때까지 유지합니다." : "저장된 대표망 순서로 돌아갔습니다.";

                // 대표망이 바뀌면 경로가 바뀌므로 다른 적용과 같이 확인 창을 거친다.
                if (response.Outcome == CycleOutcome.AwaitingConfirm && response.ApplyId is { } id)
                {
                    var status = await CallAsync(new PipeRequest(PipeRequestKind.Status), cancellationToken).ConfigureAwait(true);
                    Countdown.Start(id, status?.Status?.ConfirmDeadline);
                }
            }
        }
    }

    public async Task PauseAsync(bool pause, CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(pause ? PipeRequestKind.Pause : PipeRequestKind.Resume), cancellationToken).ConfigureAwait(true);
        if (response is { Ok: true })
        {
            Message = pause ? "일시 중지했습니다. 다시 시작할 때까지 망이 바뀌어도 다시 맞추지 않습니다." : "다시 시작했습니다.";
        }
    }

    public void EditRule(RuleRow? row) => RuleEditor.Load(row?.Rule);

    public bool SaveRule()
    {
        if (RuleEditor.Build(NetworkIds) is not { } rule)
        {
            return false;
        }

        var saved = Rules.Save(rule, RuleEditor.OriginalName);
        if (saved)
        {
            RuleEditor.Load(rule);
            RaiseSettings();
        }

        return saved;
    }

    public bool RemoveRule(string name)
    {
        var removed = Rules.Remove(name);
        if (removed)
        {
            RuleEditor.Load(null);
            RaiseSettings();
        }

        return removed;
    }

    public void EditNetwork(NetworkRow? row) => NetworkEditor.Load(row?.Network);

    /// <summary>"지금 붙어 있는 어댑터로 만들기".</summary>
    public void NetworkFromAdapter(NetSteer.Core.Host.AdapterState adapter)
    {
        // 새 망이므로 OriginalId 없이 연다(저장하면 추가).
        NetworkEditor.Load(NetworksViewModel.CreateFromAdapter(adapter, NetworkIds));
    }

    public bool SaveNetwork()
    {
        if (NetworkEditor.Build() is not { } network)
        {
            return false;
        }

        var saved = Networks.Save(network, NetworkEditor.OriginalId);
        if (saved)
        {
            NetworkEditor.Load(network);
            RaiseSettings();
        }

        return saved;
    }

    public bool RemoveNetwork(string id)
    {
        var removed = Networks.Remove(id);
        if (removed)
        {
            NetworkEditor.Load(null);
            RaiseSettings();
        }

        return removed;
    }

    private void RaiseSettings()
    {
        Networks.RaiseAll();
        Rules.RaiseAll();
        Primary.RaiseAll();
        Raise(nameof(NetworkIds));
        Raise(nameof(Draft));
    }
}

/// <summary>
/// 수동 적용 창: 서비스 없이 설정 파일 하나를 이 PC에 한 번 적용한다(관리자 권한). 앱 규칙은 빼고,
/// 확인 창처럼 마감까지 [유지]를 누르지 않으면 되돌린다. 되돌리기는 이 창의 타이머가 맡는다(서비스가 없으므로).
/// </summary>
public sealed class ManualApplyViewModel(ManualApplyHost host, TimeProvider time) : ObservableObject
{
    private NetSteerConfig? _config;
    private string? _path;
    private Guid? _applyId;
    private DateTimeOffset? _deadline;
    private ConfirmState _state;
    private int _secondsLeft;
    private string? _message;
    private IReadOnlyList<string> _skipped = [];

    public string? Path { get => _path; private set => Set(ref _path, value); }

    public IReadOnlyList<string> SkippedAppRules { get => _skipped; private set => Set(ref _skipped, value); }

    public ConfirmState State
    {
        get => _state;
        private set
        {
            Set(ref _state, value);
            Raise(nameof(IsWaiting));
        }
    }

    public bool IsWaiting => State == ConfirmState.Waiting;

    public int SecondsLeft { get => _secondsLeft; private set => Set(ref _secondsLeft, value); }

    public string? Message { get => _message; private set => Set(ref _message, value); }

    public bool Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        try
        {
            var config = ConfigSerializer.Parse(File.ReadAllText(path));
            var errors = ConfigValidator.Validate(config).Where(i => i.Severity == NetSteer.Core.IssueSeverity.Error).ToList();
            if (errors.Count > 0)
            {
                Message = "설정 파일에 오류가 있습니다: " + string.Join(" / ", errors.Select(e => e.Message));
                return false;
            }

            _config = config;
            Path = path;
            SkippedAppRules = [.. config.Rules.Where(r => r.Type == RuleType.App).Select(r => r.Name)];
            Message = SkippedAppRules.Count > 0 ? $"앱 규칙 {SkippedAppRules.Count}개는 서비스가 있어야 해서 빼고 적용합니다." : null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            Message = $"설정 파일을 읽지 못했습니다: {ex.Message}";
            return false;
        }
    }

    public async Task ApplyAsync(CancellationToken cancellationToken)
    {
        if (_config is null)
        {
            Message = "먼저 설정 파일을 여세요.";
            return;
        }

        var result = await host.ApplyAsync(_config, cancellationToken).ConfigureAwait(true);
        if (result.Error is { } error)
        {
            Message = error;
            return;
        }

        var cycle = result.Cycle!;
        if (cycle.Outcome == CycleOutcome.AwaitingConfirm && cycle.ApplyId is { } id)
        {
            _applyId = id;
            _deadline = host.ConfirmDeadline ?? time.GetUtcNow().AddSeconds(30);
            State = ConfirmState.Waiting;
            Message = "적용했습니다. 연결이 괜찮으면 [유지]를 누르세요.";
            await TickAsync(cancellationToken).ConfigureAwait(true);
        }
        else
        {
            Message = cycle.Outcome switch
            {
                CycleOutcome.NoChange => "바뀌는 것이 없습니다.",
                CycleOutcome.Refused => "적용을 거부했습니다: " + cycle.Reason,
                CycleOutcome.RolledBack => "점검에 실패해 되돌렸습니다: " + cycle.Reason,
                _ => "적용했습니다.",
            };
        }
    }

    /// <summary>1초 타이머. 마감이 지나면 이전 상태로 되돌린다.</summary>
    public async Task TickAsync(CancellationToken cancellationToken)
    {
        if (State != ConfirmState.Waiting || _deadline is not { } deadline)
        {
            return;
        }

        var left = deadline - time.GetUtcNow();
        SecondsLeft = (int)Math.Ceiling(Math.Max(0, left.TotalSeconds));
        if (left <= TimeSpan.Zero)
        {
            await host.ExpireAsync(cancellationToken).ConfigureAwait(true);
            State = ConfirmState.Expired;
            Message = "확인 시간이 지나 이전 설정으로 되돌렸습니다.";
        }
    }

    public async Task KeepAsync(CancellationToken cancellationToken)
    {
        await TickAsync(cancellationToken).ConfigureAwait(true);
        if (State != ConfirmState.Waiting || _applyId is not { } id)
        {
            return;
        }

        if (await host.KeepAsync(id, cancellationToken).ConfigureAwait(true))
        {
            State = ConfirmState.Kept;
            Message = "새 설정을 유지합니다. 서비스가 없으므로 망이 바뀌어도 다시 맞추지 않습니다.";
        }
        else
        {
            State = ConfirmState.Expired;
            Message = "확인 시간이 지나 이전 설정으로 되돌렸습니다.";
        }
    }

    public async Task RevertAsync(CancellationToken cancellationToken)
    {
        if (State != ConfirmState.Waiting)
        {
            return;
        }

        await host.RevertAsync(cancellationToken).ConfigureAwait(true);
        State = ConfirmState.Reverted;
        Message = "이전 설정으로 되돌렸습니다.";
    }
}

/// <summary>정책 편집 창: 같은 설정 화면으로 정책 본문을 고치고, 잠금을 정하고, 변경 요약을 본 뒤 TPM 키로 서명한다.</summary>
public sealed class PolicyEditViewModel : ObservableObject, ISettingsEditor
{
    private readonly ISigningKeyStore _keys;
    private PolicyEditSession _session;
    private string _keyName = "";
    private IReadOnlyList<string> _summary = [];
    private IReadOnlyList<string> _errors = [];
    private string? _message;

    public PolicyEditViewModel(ISigningKeyStore keys, PolicyEditSession session)
    {
        _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        _session = session ?? throw new ArgumentNullException(nameof(session));
        Attach();
    }

    public PolicyEditSession Session => _session;

    public NetworksViewModel Networks { get; private set; } = null!;

    public RulesViewModel Rules { get; private set; } = null!;

    public PrimaryViewModel Primary { get; private set; } = null!;

    public RuleEditor RuleEditor { get; } = new();

    public NetworkEditor NetworkEditor { get; } = new();

    public string Group
    {
        get => _session.Group;
        set
        {
            _session.Group = value ?? "";
            Raise();
        }
    }

    public long Version => _session.Version;

    public bool AllowPause
    {
        get => _session.Locks.AllowPause;
        set => Lock(_session.Locks with { AllowPause = value });
    }

    public bool AllowLocalRules
    {
        get => _session.Locks.AllowLocalRules;
        set => Lock(_session.Locks with { AllowLocalRules = value });
    }

    public string KeyName { get => _keyName; set => Set(ref _keyName, value ?? ""); }

    public IReadOnlyList<string> Summary { get => _summary; private set => Set(ref _summary, value); }

    public IReadOnlyList<string> Errors { get => _errors; private set => Set(ref _errors, value); }

    public string? Message { get => _message; private set => Set(ref _message, value); }

    public IReadOnlyList<string> NetworkIds => [.. _session.Draft.Combined.Networks.Select(n => n.Id)];

    public void Open(string json)
    {
        _session = PolicyEditSession.Open(json);
        Attach();
        Message = _session.Previous is null ? "서명하지 않은 본문을 열었습니다. 버전은 본문에 적힌 값으로 서명합니다." : $"서명본(버전 {_session.Previous.Version})을 열었습니다. 버전 {Version}로 서명합니다.";
    }

    public void Refresh() => Summary = _session.Summary();

    public bool SaveRule()
    {
        if (RuleEditor.Build(NetworkIds) is not { } rule || !Rules.Save(rule, RuleEditor.OriginalName))
        {
            Message = Rules.Message;
            return false;
        }

        RuleEditor.Load(rule);
        Changed();
        return true;
    }

    public bool SaveNetwork()
    {
        if (NetworkEditor.Build() is not { } network || !Networks.Save(network, NetworkEditor.OriginalId))
        {
            Message = Networks.Message;
            return false;
        }

        NetworkEditor.Load(network);
        Changed();
        return true;
    }

    public void EditRule(RuleRow? row) => RuleEditor.Load(row?.Rule);

    public bool RemoveRule(string name)
    {
        if (!Rules.Remove(name))
        {
            Message = Rules.Message;
            return false;
        }

        RuleEditor.Load(null);
        Changed();
        return true;
    }

    public void EditNetwork(NetworkRow? row) => NetworkEditor.Load(row?.Network);

    public void NetworkFromAdapter(NetSteer.Core.Host.AdapterState adapter) =>
        NetworkEditor.Load(NetworksViewModel.CreateFromAdapter(adapter, NetworkIds));

    public bool RemoveNetwork(string id)
    {
        if (!Networks.Remove(id))
        {
            Message = Networks.Message;
            return false;
        }

        NetworkEditor.Load(null);
        Changed();
        return true;
    }

    /// <summary>서명해 서명본 JSON을 돌려준다. 오류가 있으면 null과 Errors.</summary>
    public string? Sign()
    {
        Refresh();
        if (string.IsNullOrWhiteSpace(KeyName))
        {
            Errors = ["서명할 키 이름을 넣어 주세요."];
            return null;
        }

        var (envelope, errors) = _session.Sign(_keys, KeyName);
        Errors = errors;
        if (envelope is null)
        {
            return null;
        }

        Message = $"버전 {Version}로 서명했습니다.";
        return envelope.ToJson();
    }

    private void Lock(PolicyLocks locks)
    {
        _session.Locks = locks;
        Raise(nameof(AllowPause));
        Raise(nameof(AllowLocalRules));
        Refresh();
    }

    private void Attach()
    {
        Networks = new NetworksViewModel(_session.Draft);
        Rules = new RulesViewModel(_session.Draft);
        Primary = new PrimaryViewModel(_session.Draft);
        RuleEditor.Load(null);
        NetworkEditor.Load(null);
        Errors = [];
        Refresh();
        Raise(string.Empty);
    }

    private void Changed()
    {
        Networks.RaiseAll();
        Rules.RaiseAll();
        Primary.RaiseAll();
        Raise(nameof(NetworkIds));
        Refresh();
    }
}
