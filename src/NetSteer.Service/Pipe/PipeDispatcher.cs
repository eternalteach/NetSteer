using System.Net;
using System.Text.Json;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service.Pipe;

/// <summary>
/// 파이프 요청을 엔진과 서비스 조작에 넘긴다. 바꾸는 요청은 상승된 관리자 토큰이나 "NetSteer 운영자" 그룹만 통과하고,
/// 거부는 audit으로 기록한다(설계 "프로그램 사이 통신", 보안 설계 1번 위험). 정책이 잠근 일시 중지도 거부한다.
/// control이 없으면(엔진만 시험할 때) 설정 저장, 이력, 대표망 전환 요청은 "지원하지 않음"으로 답한다.
/// </summary>
public sealed class PipeDispatcher(
    Engine engine,
    Diagnostics diagnostics,
    Action<string> audit,
    Func<EffectiveSettings>? settings = null,
    ISettingsControl? control = null)
{
    private const string NoControl = "이 서비스는 이 요청을 지원하지 않습니다.";

    private readonly Func<EffectiveSettings>? _settings = settings ?? (control is { } c ? () => c.Settings : null);

    public async Task<PipeResponse> HandleRawAsync(string json, CallerIdentity caller, CancellationToken cancellationToken)
    {
        PipeRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<PipeRequest>(json, ConfigSerializer.Options);
        }
        catch (JsonException ex)
        {
            return PipeResponse.Fail($"요청 형식 오류: {ex.Message}");
        }

        return request is null ? PipeResponse.Fail("빈 요청") : await HandleAsync(request, caller, cancellationToken).ConfigureAwait(false);
    }

    public async Task<PipeResponse> HandleAsync(PipeRequest request, CallerIdentity caller, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(caller);
        if (PipeRequest.Changes(request.Kind) && !caller.MayChange)
        {
            audit($"거부: {caller.User}의 {request.Kind} 요청(관리자 권한으로 실행하거나 NetSteer 운영자 그룹이어야 함)");
            return PipeResponse.Fail("이 작업은 관리자 권한으로 실행하거나 NetSteer 운영자 그룹이어야 합니다.");
        }

        if (request.Kind == PipeRequestKind.Pause && _settings is not null && !_settings().PauseAllowed)
        {
            audit($"거부: {caller.User}의 {request.Kind} 요청(정책이 일시 중지를 허용하지 않음)");
            return PipeResponse.Fail("회사 정책이 일시 중지를 허용하지 않습니다.");
        }

        if (PipeRequest.Changes(request.Kind))
        {
            audit($"허용: {caller.User}의 {request.Kind} 요청");
        }

        switch (request.Kind)
        {
            case PipeRequestKind.Status:
                return new PipeResponse(true) { Status = ToStatus(engine.Status) };
            case PipeRequestKind.Preview:
                return FromPreview(await engine.PreviewAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.PreviewSettings:
                return await PreviewSettingsAsync(request, cancellationToken).ConfigureAwait(false);
            case PipeRequestKind.ReadSettings:
                return ReadSettings();
            case PipeRequestKind.Diagnose:
                return new PipeResponse(true) { Diagnostics = diagnostics.Run() };
            case PipeRequestKind.RouteTest:
                return await RouteTestAsync(request, cancellationToken).ConfigureAwait(false);
            case PipeRequestKind.ListHistory:
                return control is null ? PipeResponse.Fail(NoControl) : new PipeResponse(true) { History = control.History() };
            case PipeRequestKind.ReadHistory:
                return ReadHistory(request.HistoryId);
            case PipeRequestKind.Apply:
                return FromCycle(await engine.RunCycleAsync(CycleTrigger.User, cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.Keep:
                return await KeepAsync(request.ApplyId, cancellationToken).ConfigureAwait(false);
            case PipeRequestKind.Revert:
                var reverted = control is null
                    ? await engine.RevertAsync(cancellationToken).ConfigureAwait(false)
                    : await control.RevertAsync(cancellationToken).ConfigureAwait(false);
                return reverted ? new PipeResponse(true) : PipeResponse.Fail("되돌릴 적용이 없습니다.");
            case PipeRequestKind.Pause:
                return FromErrors(await engine.PauseAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.Resume:
                return FromCycle(await engine.ResumeAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.ResetToDefaults:
                return FromErrors(await engine.ResetToDefaultsAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.ApplySettings:
                return await ApplySettingsAsync(request, caller, cancellationToken).ConfigureAwait(false);
            case PipeRequestKind.SwitchPrimary:
                return control is null ? PipeResponse.Fail(NoControl) : FromControl(await control.SwitchPrimaryAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.ClearPrimaryOverride:
                return control is null ? PipeResponse.Fail(NoControl) : FromControl(await control.ClearPrimaryOverrideAsync(cancellationToken).ConfigureAwait(false));
            default:
                return PipeResponse.Fail($"모르는 요청: {request.Kind}");
        }
    }

    private PipeResponse ReadSettings()
    {
        if (_settings is null)
        {
            return PipeResponse.Fail("설정을 읽을 수 없습니다.");
        }

        var effective = _settings();
        return new PipeResponse(true)
        {
            Settings = effective.Config,
            Saved = control?.Saved,
            LockedRules = [.. effective.LockedRules.Order(StringComparer.Ordinal)],
            PauseAllowed = effective.PauseAllowed,
            Issues = effective.Warnings,
        };
    }

    private async Task<PipeResponse> PreviewSettingsAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        if (control is null)
        {
            return PipeResponse.Fail(NoControl);
        }

        var result = await control.PreviewCandidateAsync(new SettingsCandidate(request.Settings, request.Local), cancellationToken).ConfigureAwait(false);
        return result.Preview is null
            ? FromIssues(result.Errors)
            : FromPreview(result.Preview) with { Issues = [.. result.Errors, .. result.Preview.Plan.Refusals, .. result.Preview.Plan.Warnings] };
    }

    private async Task<PipeResponse> ApplySettingsAsync(PipeRequest request, CallerIdentity caller, CancellationToken cancellationToken)
    {
        if (control is null)
        {
            return PipeResponse.Fail(NoControl);
        }

        var result = await control.ApplyCandidateAsync(new SettingsCandidate(request.Settings, request.Local), caller.User, cancellationToken).ConfigureAwait(false);
        return result.Cycle is null ? FromIssues(result.Errors) : FromCycle(result.Cycle);
    }

    private PipeResponse ReadHistory(string? id)
    {
        if (control is null)
        {
            return PipeResponse.Fail(NoControl);
        }

        var record = string.IsNullOrWhiteSpace(id) ? null : control.ReadHistory(id);
        return record is null ? PipeResponse.Fail("그 이력을 찾을 수 없습니다.") : new PipeResponse(true) { HistoryRecord = record };
    }

    private async Task<PipeResponse> KeepAsync(Guid? applyId, CancellationToken cancellationToken)
    {
        if (applyId is not { } id)
        {
            return PipeResponse.Fail("확인할 적용 번호가 없습니다.");
        }

        var kept = control is null
            ? await engine.ConfirmAsync(id, cancellationToken).ConfigureAwait(false)
            : await control.KeepAsync(id, cancellationToken).ConfigureAwait(false);
        return kept ? new PipeResponse(true) { ApplyId = id } : PipeResponse.Fail("확인을 기다리는 적용이 없거나 시간이 지났습니다.");
    }

    private async Task<PipeResponse> RouteTestAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Address))
        {
            return PipeResponse.Fail("주소나 도메인을 넣어 주세요.");
        }

        if (request.Port is { } port && port is < 1 or > 65535)
        {
            return PipeResponse.Fail("포트는 1~65535여야 합니다.");
        }

        if (!IPAddress.TryParse(request.Address, out _) && Uri.CheckHostName(request.Address.Trim()) != UriHostNameType.Dns)
        {
            return PipeResponse.Fail("주소나 도메인을 읽을 수 없습니다.");
        }

        try
        {
            return new PipeResponse(true) { RouteTest = await engine.RouteTestAsync(request.Address.Trim(), request.Port, cancellationToken).ConfigureAwait(false) };
        }
        catch (InvalidOperationException ex)
        {
            return PipeResponse.Fail(ex.Message);
        }
    }

    private PipeResponse FromPreview(Preview preview)
    {
        var peers = engine.ActiveRemotePeers();
        return new PipeResponse(true)
        {
            Changes = [.. preview.Changes.Changes.Select(c => ToChange(c, peers))],
            Issues = [.. preview.Plan.Refusals, .. preview.Plan.Warnings],
        };
    }

    private static PipeResponse FromCycle(CycleResult result) =>
        new(result.Outcome is CycleOutcome.Committed or CycleOutcome.AwaitingConfirm or CycleOutcome.NoChange)
        {
            ApplyId = result.ApplyId,
            Outcome = result.Outcome,
            Error = result.Reason,
            Issues = [.. result.Plan?.Refusals ?? [], .. result.Warnings],
        };

    private static PipeResponse FromControl(ControlResult result) =>
        result.Cycle is null ? PipeResponse.Fail(result.Error ?? "처리하지 못했습니다.") : FromCycle(result.Cycle);

    private static PipeResponse FromIssues(IReadOnlyList<Issue> errors) =>
        new(false) { Error = errors.Count == 0 ? "처리하지 못했습니다." : string.Join(" / ", errors.Select(e => e.Message)), Issues = errors };

    private static PipeResponse FromErrors(IReadOnlyList<string> errors) =>
        errors.Count == 0 ? new PipeResponse(true) : PipeResponse.Fail(string.Join(" / ", errors));

    private PipeStatus ToStatus(EngineStatus s) => new(
        s.State,
        s.Paused,
        s.Last?.Outcome,
        s.LastReason ?? s.Last?.Reason,
        s.ConfirmDeadline,
        s.Last?.Plan?.PrimaryNetworkId,
        s.Last?.Plan?.PrimaryManagedByVpn ?? false,
        s.Last?.Plan?.Rules ?? [],
        s.Last?.Warnings ?? [])
    {
        Adapters = s.Last?.Plan?.Matches ?? [],
        Health = control?.Health,
        SkippedPrimaries = control?.SkippedPrimaries ?? [],
        Policy = control?.Policy,
    };

    private static PipeChange ToChange(Change change, IReadOnlyList<IPAddress> peers)
    {
        var rule = change.Item switch
        {
            RouteItem r => r.Rule,
            NrptItem n => n.Rule,
            FirewallItem f => f.Rule,
            _ => null,
        };
        var remote = change.Item is RouteItem route && peers.Any(route.Destination.Contains)
            || change.Previous is RouteItem before && peers.Any(before.Destination.Contains);
        return new PipeChange(change.Kind, Describe(change), rule, remote);
    }

    private static string Describe(Change change) => change.Item switch
    {
        RouteItem r => $"{change.Kind} route {r.Destination} via {r.NextHop?.ToString() ?? "on-link"} on {r.AdapterId} ({r.Rule})",
        MetricItem m => $"{change.Kind} metric {m.AdapterId} {m.Family} {m.Metric}",
        NrptItem n => $"{change.Kind} nrpt {n.Namespace} -> {string.Join(",", n.Servers)} ({n.Rule})",
        FirewallItem f => $"{change.Kind} firewall {f.Name}",
        _ => $"{change.Kind} {change.Item.Key}",
    };
}
