using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Platform;

namespace NetSteer.Service;

public enum CycleTrigger
{
    /// <summary>변경 알림, 시작, 정책 갱신. 확인 창 없이 확정한다.</summary>
    Automatic,

    /// <summary>사용자가 [적용]을 눌렀다. 확인 시간 안에 [유지]가 와야 확정한다.</summary>
    User,
}

public enum CycleOutcome
{
    NoChange,
    Committed,
    AwaitingConfirm,
    RolledBack,
    Refused,
    Paused,
}

public sealed record CycleResult(CycleOutcome Outcome, Plan? Plan, Guid? ApplyId, string? Reason)
{
    public IReadOnlyList<Issue> Warnings { get; init; } = [];
}

/// <summary>
/// 감지 → 계획 → 비교 → 스냅샷 → 적용 → 점검 → 확정 또는 복원(설계 "적용 순서" 1~7).
/// 한 번에 한 주기만 돈다.
/// </summary>
public sealed class Engine : IDisposable
{
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);

    private readonly PlatformServices _platform;
    private readonly Func<NetSteerConfig> _config;
    private readonly Journal _journal;
    private readonly TimeProvider _time;
    private readonly ProtectedList _protected;
    private readonly ChangeApplier _applier;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public Engine(PlatformServices platform, Func<NetSteerConfig> config, Journal journal, TimeProvider time, ProtectedList protectedList)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _config = config ?? throw new ArgumentNullException(nameof(config));
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _protected = protectedList ?? throw new ArgumentNullException(nameof(protectedList));
        _applier = new ChangeApplier(platform);
    }

    public void Dispose() => _gate.Dispose();

    /// <summary>마지막 주기 결과. 파이프의 상태 읽기가 쓴다.</summary>
    public CycleResult? LastResult { get; private set; }

    public async Task<CycleResult> RunCycleAsync(CycleTrigger trigger, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            LastResult = await RunCycleCoreAsync(trigger, cancellationToken).ConfigureAwait(false);
            return LastResult;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<CycleResult> RunCycleCoreAsync(CycleTrigger trigger, CancellationToken cancellationToken)
    {
        if (_journal.Data.Paused)
        {
            return new CycleResult(CycleOutcome.Paused, null, null, "일시 중지 중");
        }

        var config = _config();
        var host = _platform.Host.ReadHost();
        var plan = Planner.Compute(config, host, _protected);
        if (!plan.CanApply)
        {
            return new CycleResult(CycleOutcome.Refused, plan, null, string.Join(" / ", plan.Refusals.Select(r => r.Message)))
            {
                Warnings = plan.Warnings,
            };
        }

        var changes = Differ.Diff(plan.Desired, CurrentOwned());
        if (changes.IsEmpty)
        {
            return new CycleResult(CycleOutcome.NoChange, plan, null, null) { Warnings = plan.Warnings };
        }

        var applyId = Guid.NewGuid();
        _journal.Update(d => d with { State = JournalState.Applying, ApplyId = applyId, Undo = [], ConfirmDeadline = null });
        try
        {
            foreach (var change in changes.Changes)
            {
                var undo = _applier.Apply(change).ToList();
                _journal.Update(d => d with { Undo = [.. d.Undo, .. undo] });
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException)
        {
            return Rollback(plan, applyId, $"적용 실패: {ex.Message}");
        }

        var failedProbe = await ProbeAsync(config, plan, changes, cancellationToken).ConfigureAwait(false);
        if (failedProbe is not null)
        {
            return Rollback(plan, applyId, $"점검 실패: {failedProbe}에 연결할 수 없음");
        }

        Commit(plan.Desired);
        return new CycleResult(CycleOutcome.Committed, plan, applyId, null) { Warnings = plan.Warnings };
    }

    /// <summary>NetSteer가 만들어 지금도 남아 있는 항목. Differ의 "지금 상태"다.</summary>
    private DesiredState CurrentOwned()
    {
        var table = _platform.Routes.List().Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
        var owned = _journal.Data;
        return new DesiredState
        {
            Routes = [.. owned.OwnedRoutes.Where(r => table.Contains(r.Key))],
            Metrics = [.. owned.OwnedMetrics.Select(m =>
            {
                var now = _platform.Metrics.Read(m.AdapterId, m.Family);
                return now.Automatic ? m with { Metric = -1 } : m with { Metric = now.Metric };
            })],
            Nrpt = _platform.Nrpt.ListOwned(),
            Firewall = _platform.Firewall.ListOwned(),
        };
    }

    private async Task<string?> ProbeAsync(NetSteerConfig config, Plan plan, ChangeSet changes, CancellationToken cancellationToken)
    {
        var targets = new List<string>();
        var changedRules = changes.Changes.Select(c => c.Item.Rule).ToHashSet(StringComparer.Ordinal);
        targets.AddRange(config.Rules.Where(r => r.Probe is not null && changedRules.Contains(r.Name)).Select(r => r.Probe!));
        if (changes.Changes.Any(c => c.Item is MetricItem) && plan.PrimaryNetworkId is not null && !plan.PrimaryManagedByVpn)
        {
            targets.Add(config.Primary.Probe);
        }

        foreach (var target in targets.Distinct(StringComparer.Ordinal))
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri)
                || !await _platform.Probe.TryConnectAsync(uri, ProbeTimeout, cancellationToken).ConfigureAwait(false))
            {
                return target;
            }
        }

        return null;
    }

    private void Commit(DesiredState desired) =>
        _journal.Update(d => d with
        {
            State = JournalState.Committed,
            Undo = [],
            ConfirmDeadline = null,
            OwnedRoutes = desired.Routes,
            OwnedMetrics = desired.Metrics,
            LastReason = null,
        });

    private CycleResult Rollback(Plan plan, Guid applyId, string reason)
    {
        var errors = UndoAll();
        var full = errors.Count == 0 ? reason : $"{reason} (되돌리기 중 오류: {string.Join(" / ", errors)})";
        _journal.Update(d => d with { State = JournalState.RolledBack, Undo = [], ConfirmDeadline = null, LastReason = full });
        return new CycleResult(CycleOutcome.RolledBack, plan, applyId, full) { Warnings = plan.Warnings };
    }

    /// <summary>쌓인 되돌리기를 거꾸로 실행한다. 하나가 실패해도 나머지는 계속하고, 실패는 모아서 알린다.</summary>
    private List<string> UndoAll()
    {
        var errors = new List<string>();
        foreach (var step in _journal.Data.Undo.Reverse())
        {
            try
            {
                _applier.Undo(step);
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException)
            {
                errors.Add($"{step.Kind}: {ex.Message}");
            }
        }

        return errors;
    }
}
