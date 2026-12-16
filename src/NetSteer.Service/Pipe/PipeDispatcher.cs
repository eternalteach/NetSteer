using System.Net;
using System.Text.Json;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service.Pipe;

/// <summary>
/// 파이프 요청을 엔진에 넘긴다. 바꾸는 요청은 상승된 관리자 토큰이나 "NetSteer 운영자" 그룹만 통과하고,
/// 거부는 audit으로 기록한다(설계 "프로그램 사이 통신", 보안 설계 1번 위험). 정책이 잠근 일시 중지도 거부한다.
/// </summary>
public sealed class PipeDispatcher(Engine engine, Diagnostics diagnostics, Action<string> audit, Func<EffectiveSettings>? settings = null)
{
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

        if (request.Kind == PipeRequestKind.Pause && settings is not null && !settings().PauseAllowed)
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
                var preview = await engine.PreviewAsync(cancellationToken).ConfigureAwait(false);
                return new PipeResponse(true)
                {
                    Changes = [.. preview.Changes.Changes.Select(Describe)],
                    Issues = [.. preview.Plan.Refusals, .. preview.Plan.Warnings],
                };
            case PipeRequestKind.ReadSettings:
                if (settings is null)
                {
                    return PipeResponse.Fail("설정을 읽을 수 없습니다.");
                }

                var effective = settings();
                return new PipeResponse(true)
                {
                    Settings = effective.Config,
                    LockedRules = [.. effective.LockedRules.Order(StringComparer.Ordinal)],
                    PauseAllowed = effective.PauseAllowed,
                    Issues = effective.Warnings,
                };
            case PipeRequestKind.Diagnose:
                return new PipeResponse(true) { Diagnostics = diagnostics.Run() };
            case PipeRequestKind.RouteTest:
                if (!IPAddress.TryParse(request.Address, out var address))
                {
                    return PipeResponse.Fail("주소를 읽을 수 없습니다.");
                }

                var test = await engine.PreviewAsync(cancellationToken).ConfigureAwait(false);
                return new PipeResponse(true) { RouteTest = test.RouteTest(address) };
            case PipeRequestKind.Apply:
                return FromCycle(await engine.RunCycleAsync(CycleTrigger.User, cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.Keep:
                return request.ApplyId is { } id && await engine.ConfirmAsync(id, cancellationToken).ConfigureAwait(false)
                    ? new PipeResponse(true) { ApplyId = id }
                    : PipeResponse.Fail("확인을 기다리는 적용이 없거나 시간이 지났습니다.");
            case PipeRequestKind.Revert:
                return await engine.RevertAsync(cancellationToken).ConfigureAwait(false)
                    ? new PipeResponse(true)
                    : PipeResponse.Fail("되돌릴 적용이 없습니다.");
            case PipeRequestKind.Pause:
                return FromErrors(await engine.PauseAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.Resume:
                return FromCycle(await engine.ResumeAsync(cancellationToken).ConfigureAwait(false));
            case PipeRequestKind.ResetToDefaults:
                return FromErrors(await engine.ResetToDefaultsAsync(cancellationToken).ConfigureAwait(false));
            default:
                return PipeResponse.Fail($"모르는 요청: {request.Kind}");
        }
    }

    private static PipeResponse FromCycle(CycleResult result) =>
        new(result.Outcome is CycleOutcome.Committed or CycleOutcome.AwaitingConfirm or CycleOutcome.NoChange)
        {
            ApplyId = result.ApplyId,
            Error = result.Reason,
            Issues = [.. result.Plan?.Refusals ?? [], .. result.Warnings],
        };

    private static PipeResponse FromErrors(IReadOnlyList<string> errors) =>
        errors.Count == 0 ? new PipeResponse(true) : PipeResponse.Fail(string.Join(" / ", errors));

    private static PipeStatus ToStatus(EngineStatus s) => new(
        s.State,
        s.Paused,
        s.Last?.Outcome,
        s.LastReason ?? s.Last?.Reason,
        s.ConfirmDeadline,
        s.Last?.Plan?.PrimaryNetworkId,
        s.Last?.Plan?.PrimaryManagedByVpn ?? false,
        s.Last?.Plan?.Rules ?? [],
        s.Last?.Warnings ?? []);

    private static string Describe(Change change) => change.Item switch
    {
        RouteItem r => $"{change.Kind} route {r.Destination} via {r.NextHop?.ToString() ?? "on-link"} on {r.AdapterId} ({r.Rule})",
        MetricItem m => $"{change.Kind} metric {m.AdapterId} {m.Family} {m.Metric}",
        NrptItem n => $"{change.Kind} nrpt {n.Namespace} -> {string.Join(",", n.Servers)} ({n.Rule})",
        FirewallItem f => $"{change.Kind} firewall {f.Name}",
        _ => $"{change.Kind} {change.Item.Key}",
    };
}
