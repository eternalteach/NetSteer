using NetSteer.Core;
using NetSteer.Service;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

/// <summary>미리보기 화면: 변경 목록(원격 접속에 걸리는 변경은 따로 표시), 적용, 이력과 이 시점으로 되돌리기, 기본값 복원.</summary>
public sealed class PreviewViewModel(INetSteerClient client, SettingsDraft draft, ConfirmCountdown countdown) : ServiceViewModel(client)
{
    private IReadOnlyList<PipeChange> _changes = [];
    private IReadOnlyList<Issue> _issues = [];
    private IReadOnlyList<HistoryEntry> _history = [];
    private bool _canApply;

    public IReadOnlyList<PipeChange> Changes
    {
        get => _changes;
        private set
        {
            Set(ref _changes, value);
            Raise(nameof(RemoteSessionChanges));
        }
    }

    /// <summary>지금 원격 접속(RDP, SSH)이 쓰는 경로를 건드리는 변경. 화면은 빨간색으로 따로 보여 준다.</summary>
    public IReadOnlyList<PipeChange> RemoteSessionChanges => [.. _changes.Where(c => c.AffectsRemoteSession)];

    /// <summary>거부 이유와 경고. 오류가 있으면 적용할 수 없다.</summary>
    public IReadOnlyList<Issue> Issues
    {
        get => _issues;
        private set => Set(ref _issues, value);
    }

    public IReadOnlyList<HistoryEntry> History
    {
        get => _history;
        private set => Set(ref _history, value);
    }

    public bool CanApply
    {
        get => _canApply;
        private set => Set(ref _canApply, value);
    }

    public ConfirmCountdown Countdown => countdown;

    /// <summary>고친 사본을 서비스에 보내 미리 본다. 서비스는 아무것도 쓰지 않는다.</summary>
    public async Task PreviewAsync(CancellationToken cancellationToken)
    {
        var candidate = draft.Candidate();
        var response = await CallAsync(new PipeRequest(PipeRequestKind.PreviewSettings) { Settings = candidate.Config, Local = candidate.Local }, cancellationToken).ConfigureAwait(true);
        Changes = response?.Changes ?? [];
        Issues = response?.Issues ?? [];
        CanApply = response is { Ok: true } && !Issues.Any(i => i.Severity == IssueSeverity.Error);
        if (response is { Ok: true })
        {
            Message = Changes.Count == 0 ? "바뀌는 것이 없습니다." : $"변경 {Changes.Count}개" + (RemoteSessionChanges.Count > 0 ? $", 그중 {RemoteSessionChanges.Count}개는 지금 원격 접속이 쓰는 경로입니다." : "");
        }
    }

    /// <summary>[적용]: 저장 후 적용하고 확인 창을 연다. 권한이 없으면 서비스가 거절한다.</summary>
    public async Task ApplyAsync(CancellationToken cancellationToken)
    {
        var candidate = draft.Candidate();
        var response = await CallAsync(new PipeRequest(PipeRequestKind.ApplySettings) { Settings = candidate.Config, Local = candidate.Local }, cancellationToken).ConfigureAwait(true);
        if (response is not { Ok: true })
        {
            Issues = response?.Issues ?? Issues;
            return;
        }

        CanApply = false;
        if (response.Outcome == CycleOutcome.AwaitingConfirm && response.ApplyId is { } id)
        {
            var status = await CallAsync(new PipeRequest(PipeRequestKind.Status), cancellationToken).ConfigureAwait(true);
            countdown.Start(id, status?.Status?.ConfirmDeadline);
            Message = "적용했습니다. 연결이 괜찮으면 확인 창에서 [유지]를 누르세요.";
        }
        else
        {
            Message = response.Outcome == CycleOutcome.NoChange ? "바뀌는 것이 없어 저장만 했습니다." : "저장하고 적용했습니다.";
        }
    }

    public async Task LoadHistoryAsync(CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.ListHistory), cancellationToken).ConfigureAwait(true);
        History = response?.History ?? [];
    }

    /// <summary>"이 시점으로 되돌리기": 그 이력을 고칠 사본으로 삼고 미리보기를 연다. 적용은 [적용]을 눌러야 한다.</summary>
    public async Task PreviewHistoryAsync(string id, CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.ReadHistory) { HistoryId = id }, cancellationToken).ConfigureAwait(true);
        if (response?.HistoryRecord is { } record)
        {
            draft.LoadHistory(record);
            await PreviewAsync(cancellationToken).ConfigureAwait(true);
        }
    }

    /// <summary>[기본값 복원]: NetSteer가 만든 것을 모두 지운다.</summary>
    public async Task ResetToDefaultsAsync(CancellationToken cancellationToken)
    {
        var response = await CallAsync(new PipeRequest(PipeRequestKind.ResetToDefaults), cancellationToken).ConfigureAwait(true);
        if (response is { Ok: true })
        {
            Message = "NetSteer가 만든 경로와 설정을 모두 지우고 Windows 기본 상태로 돌렸습니다.";
        }
    }
}

public enum ConfirmState
{
    Idle,
    Waiting,
    Kept,
    Expired,
    Reverted,
}

/// <summary>
/// 30초 확인 창. 서비스가 준 마감 시각까지 남은 시간을 세고, [유지]를 누르면 Keep을 보낸다.
/// 마감이 지나면 서비스가 이전 상태로 되돌리므로 창은 닫히고 그렇게 알린다. Tick은 화면 타이머가 1초마다 부른다.
/// </summary>
public sealed class ConfirmCountdown(INetSteerClient client, TimeProvider time) : ServiceViewModel(client)
{
    private Guid? _applyId;
    private DateTimeOffset _deadline;
    private ConfirmState _state;
    private TimeSpan _remaining;

    public ConfirmState State
    {
        get => _state;
        private set
        {
            Set(ref _state, value);
            Raise(nameof(IsOpen));
        }
    }

    public bool IsOpen => State == ConfirmState.Waiting;

    public TimeSpan Remaining
    {
        get => _remaining;
        private set
        {
            Set(ref _remaining, value);
            Raise(nameof(SecondsLeft));
        }
    }

    public int SecondsLeft => (int)Math.Ceiling(Math.Max(0, Remaining.TotalSeconds));

    /// <summary>deadline이 없으면(상태를 못 읽음) 기본 30초로 센다. 서비스는 자기 마감으로 되돌린다.</summary>
    public void Start(Guid applyId, DateTimeOffset? deadline)
    {
        _applyId = applyId;
        _deadline = deadline ?? time.GetUtcNow().AddSeconds(30);
        Message = null;
        State = ConfirmState.Waiting;
        Tick();
    }

    public void Tick()
    {
        if (State != ConfirmState.Waiting)
        {
            return;
        }

        Remaining = _deadline - time.GetUtcNow();
        if (Remaining <= TimeSpan.Zero)
        {
            Remaining = TimeSpan.Zero;
            State = ConfirmState.Expired;
            Message = "확인 시간이 지나 이전 설정으로 되돌렸습니다.";
        }
    }

    public async Task KeepAsync(CancellationToken cancellationToken)
    {
        Tick();
        if (State != ConfirmState.Waiting || _applyId is not { } id)
        {
            return;
        }

        var response = await CallAsync(new PipeRequest(PipeRequestKind.Keep) { ApplyId = id }, cancellationToken).ConfigureAwait(true);
        if (response is { Ok: true })
        {
            State = ConfirmState.Kept;
            Message = "새 설정을 유지합니다.";
        }
        else if (response is not null)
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

        var response = await CallAsync(new PipeRequest(PipeRequestKind.Revert), cancellationToken).ConfigureAwait(true);
        if (response is not null)
        {
            State = ConfirmState.Reverted;
            Message = "이전 설정으로 되돌렸습니다.";
        }
    }
}
