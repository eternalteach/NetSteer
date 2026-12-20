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

public sealed record Preview(Plan Plan, ChangeSet Changes)
{
    /// <summary>이 주소로 가는 연결이 어느 망, 어느 규칙으로 나가는지(가장 긴 일치, 없으면 대표망).</summary>
    public RouteTestResult RouteTest(System.Net.IPAddress address)
    {
        var route = Plan.Desired.Routes.Where(r => r.Destination.Contains(address)).MaxBy(r => r.Destination.Length);
        if (route is null)
        {
            return new RouteTestResult(Plan.PrimaryManagedByVpn ? null : Plan.PrimaryNetworkId, null, null);
        }

        var network = Plan.Matches.FirstOrDefault(m => m.Adapter.Id == route.AdapterId)?.NetworkId;
        return new RouteTestResult(network, route.Rule, route.AdapterId);
    }
}

public sealed record RouteTestResult(string? NetworkId, string? Rule, Guid? AdapterId)
{
    public System.Net.IPAddress? Address { get; init; }

    /// <summary>도메인을 넣었으면 풀이 결과.</summary>
    public IReadOnlyList<System.Net.IPAddress> Resolved { get; init; } = [];

    /// <summary>Windows가 실제로 고른 경로. 이 PC에서 알 수 없으면 null.</summary>
    public BestRoute? Actual { get; init; }

    /// <summary>[연결 테스트]를 했으면 결과.</summary>
    public bool? Connected { get; init; }
}

public sealed record EngineStatus(JournalState State, bool Paused, CycleResult? Last, string? LastReason, DateTimeOffset? ConfirmDeadline);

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
    private readonly Func<ProtectedList> _protected;
    private readonly ChangeApplier _applier;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public Engine(PlatformServices platform, Func<NetSteerConfig> config, Journal journal, TimeProvider time, ProtectedList protectedList)
        : this(platform, config, journal, time, Fixed(protectedList))
    {
    }

    /// <summary>정책이 보호 목록을 늘릴 수 있어 매 주기 다시 읽는다.</summary>
    public Engine(PlatformServices platform, Func<NetSteerConfig> config, Journal journal, TimeProvider time, Func<ProtectedList> protectedList)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _config = config ?? throw new ArgumentNullException(nameof(config));
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _protected = protectedList ?? throw new ArgumentNullException(nameof(protectedList));
        _applier = new ChangeApplier(platform);
    }

    public void Dispose() => _gate.Dispose();

    private static Func<ProtectedList> Fixed(ProtectedList list)
    {
        ArgumentNullException.ThrowIfNull(list);
        return () => list;
    }

    /// <summary>마지막 주기 결과. 파이프의 상태 읽기가 쓴다.</summary>
    public CycleResult? LastResult { get; private set; }

    /// <summary>지금 원격 접속(RDP, SSH)의 상대 주소. 미리보기에서 걸리는 변경을 표시하는 데 쓴다.</summary>
    public IReadOnlyList<System.Net.IPAddress> ActiveRemotePeers() => _platform.RemoteSessions.ActiveRemotePeers();

    public Task<CycleResult> RunCycleAsync(CycleTrigger trigger, CancellationToken cancellationToken) =>
        LockedAsync(async () => LastResult = await RunCycleCoreAsync(trigger, cancellationToken).ConfigureAwait(false), cancellationToken);

    /// <summary>[유지]. 기다리는 적용의 id가 맞고 시간이 남았을 때만 확정한다.</summary>
    public Task<bool> ConfirmAsync(Guid applyId, CancellationToken cancellationToken) =>
        LockedAsync(() =>
        {
            var d = _journal.Data;
            if (d.State != JournalState.AwaitingConfirm || d.ApplyId != applyId || _time.GetUtcNow() >= d.ConfirmDeadline)
            {
                return Task.FromResult(false);
            }

            Commit(d.PendingRoutes, d.PendingMetrics);
            return Task.FromResult(true);
        }, cancellationToken);

    /// <summary>확인 시간이 지났으면 되돌린다. 서비스가 1초마다 부른다.</summary>
    public Task<bool> ExpireConfirmAsync(CancellationToken cancellationToken) =>
        LockedAsync(() =>
        {
            var d = _journal.Data;
            if (d.State != JournalState.AwaitingConfirm || _time.GetUtcNow() < d.ConfirmDeadline)
            {
                return Task.FromResult(false);
            }

            LastResult = Rollback(LastResult?.Plan, d.ApplyId, "확인 시간이 지나 되돌림");
            return Task.FromResult(true);
        }, cancellationToken);

    /// <summary>
    /// 서비스 시작 때 한 번. 저널이 적용 중이거나 확인 대기로 남아 있으면(도중에 꺼짐) 스냅샷으로 되돌린다.
    /// </summary>
    public Task<bool> RecoverAsync(CancellationToken cancellationToken) =>
        LockedAsync(() =>
        {
            var d = _journal.Data;
            if (d.State is not (JournalState.Applying or JournalState.AwaitingConfirm))
            {
                return Task.FromResult(false);
            }

            LastResult = Rollback(null, d.ApplyId, "서비스가 적용 도중 멈췄던 것을 되돌림");
            return Task.FromResult(true);
        }, cancellationToken);

    private async Task<T> LockedAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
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

        if (_journal.State == JournalState.AwaitingConfirm)
        {
            return new CycleResult(CycleOutcome.AwaitingConfirm, LastResult?.Plan, _journal.Data.ApplyId, "[유지]를 기다리는 중");
        }

        var config = _config();
        var warnings = new List<Issue>();
        var host = await ResolveDomainsAsync(config, _platform.Host.ReadHost(), warnings, cancellationToken).ConfigureAwait(false);
        var plan = Planner.Compute(config, host, _protected());
        if (!plan.CanApply)
        {
            return new CycleResult(CycleOutcome.Refused, plan, null, string.Join(" / ", plan.Refusals.Select(r => r.Message)))
            {
                Warnings = [.. plan.Warnings, .. warnings],
            };
        }

        plan = ApplyNrptLock(plan, warnings);
        var table = _platform.Routes.List();
        var stopped = TrackRouteRemovals(table, warnings);
        plan = plan with { Desired = plan.Desired with { Routes = [.. plan.Desired.Routes.Where(r => !stopped.Contains(r.Rule))] } };

        var current = CurrentOwned(table);
        var changes = Differ.Diff(plan.Desired, current);
        if (trigger == CycleTrigger.Automatic)
        {
            changes = SkipRemoteSessionRoutes(changes, warnings);
        }

        plan = plan with { Warnings = [.. plan.Warnings, .. warnings] };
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
        catch (Exception ex) when (IsPlatformFailure(ex))
        {
            return Rollback(plan, applyId, $"적용 실패: {ex.Message}");
        }

        var failedProbe = await ProbeAsync(config, plan, changes, cancellationToken).ConfigureAwait(false);
        if (failedProbe is not null)
        {
            return Rollback(plan, applyId, $"점검 실패: {failedProbe}에 연결할 수 없음");
        }

        plan = CheckAdapterOrder(host, plan, changes);
        var routes = RoutesAfter(current.Routes, changes);
        if (trigger == CycleTrigger.User)
        {
            var deadline = _time.GetUtcNow().AddSeconds(config.Options.ConfirmSeconds);
            _journal.Update(d => d with
            {
                State = JournalState.AwaitingConfirm,
                ConfirmDeadline = deadline,
                PendingRoutes = routes,
                PendingMetrics = plan.Desired.Metrics,
            });
            return new CycleResult(CycleOutcome.AwaitingConfirm, plan, applyId, null) { Warnings = plan.Warnings };
        }

        Commit(routes, plan.Desired.Metrics);
        return new CycleResult(CycleOutcome.Committed, plan, applyId, null) { Warnings = plan.Warnings };
    }

    /// <summary>바꿀 내용 미리보기. 아무것도 쓰지 않는다.</summary>
    public Task<Preview> PreviewAsync(CancellationToken cancellationToken) =>
        LockedAsync(() => PreviewCoreAsync(_config(), _protected(), cancellationToken), cancellationToken);

    /// <summary>저장하기 전 설정으로 미리보기(설정 프로그램의 [미리보기]). 아무것도 쓰지 않는다.</summary>
    public Task<Preview> PreviewAsync(NetSteerConfig config, ProtectedList protectedList, CancellationToken cancellationToken) =>
        LockedAsync(() => PreviewCoreAsync(config, protectedList, cancellationToken), cancellationToken);

    /// <summary>
    /// 경로 테스트: 이 주소(또는 도메인)가 NetSteer 계획상 어느 망·규칙으로 가는지, Windows가 실제로 고른 경로,
    /// 포트를 주면 TCP 연결 결과까지.
    /// </summary>
    public async Task<RouteTestResult> RouteTestAsync(string target, int? port, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(target);
        IReadOnlyList<System.Net.IPAddress> resolved = [];
        if (!System.Net.IPAddress.TryParse(target, out var address))
        {
            try
            {
                resolved = await _platform.Resolver.ResolveAsync(target, cancellationToken).ConfigureAwait(false);
            }
            catch (System.Net.Sockets.SocketException ex)
            {
                throw new InvalidOperationException($"{target}의 주소를 찾지 못했습니다: {ex.Message}", ex);
            }

            address = (resolved.Count > 0 ? resolved[0] : null) ?? throw new InvalidOperationException($"{target}의 주소를 찾지 못했습니다.");
        }

        var preview = await PreviewAsync(cancellationToken).ConfigureAwait(false);
        var result = preview.RouteTest(address) with
        {
            Address = address,
            Resolved = resolved,
            Actual = _platform.BestRoute?.Find(address),
        };
        if (port is { } p)
        {
            var uri = new Uri($"tcp://{(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString())}:{p}");
            result = result with { Connected = await _platform.Probe.TryConnectAsync(uri, ProbeTimeout, cancellationToken).ConfigureAwait(false) };
        }

        return result;
    }

    private async Task<Preview> PreviewCoreAsync(NetSteerConfig config, ProtectedList protectedList, CancellationToken cancellationToken)
    {
        var warnings = new List<Issue>();
        var host = await ResolveDomainsAsync(config, _platform.Host.ReadHost(), warnings, cancellationToken).ConfigureAwait(false);
        var plan = ApplyNrptLock(Planner.Compute(config, host, protectedList), warnings);
        var stopped = _journal.Data.StoppedRules.ToHashSet(StringComparer.Ordinal);
        plan = plan with
        {
            Desired = plan.Desired with { Routes = [.. plan.Desired.Routes.Where(r => !stopped.Contains(r.Rule))] },
            Warnings = [.. plan.Warnings, .. warnings],
        };
        var changes = plan.CanApply ? Differ.Diff(plan.Desired, CurrentOwned(_platform.Routes.List())) : new ChangeSet([]);
        return new Preview(plan, changes);
    }

    /// <summary>지금 상태(파이프의 상태 읽기).</summary>
    public EngineStatus Status => new(_journal.State, _journal.Data.Paused, LastResult, _journal.Data.LastReason, _journal.Data.ConfirmDeadline);

    /// <summary>[기본값으로 복원]. NetSteer가 만든 것만 지우고, VPN이 아닌 어댑터를 자동 메트릭으로 돌린 뒤 DHCP를 갱신한다.</summary>
    public Task<IReadOnlyList<string>> ResetToDefaultsAsync(CancellationToken cancellationToken) =>
        LockedAsync(() => Task.FromResult<IReadOnlyList<string>>(ResetCore(paused: _journal.Data.Paused)), cancellationToken);

    /// <summary>[일시 중지]. 기본값 복원과 같은 상태로 두고 감시를 멈춘다.</summary>
    public Task<IReadOnlyList<string>> PauseAsync(CancellationToken cancellationToken) =>
        LockedAsync(() => Task.FromResult<IReadOnlyList<string>>(ResetCore(paused: true)), cancellationToken);

    public Task<CycleResult> ResumeAsync(CancellationToken cancellationToken) =>
        LockedAsync(async () =>
        {
            _journal.Update(d => d with { Paused = false });
            return LastResult = await RunCycleCoreAsync(CycleTrigger.Automatic, cancellationToken).ConfigureAwait(false);
        }, cancellationToken);

    /// <summary>[되돌리기]. 확인을 기다리는 적용이 있으면 바로 되돌린다.</summary>
    public Task<bool> RevertAsync(CancellationToken cancellationToken) =>
        LockedAsync(() =>
        {
            if (_journal.State != JournalState.AwaitingConfirm)
            {
                return Task.FromResult(false);
            }

            LastResult = Rollback(LastResult?.Plan, _journal.Data.ApplyId, "사용자가 되돌림");
            return Task.FromResult(true);
        }, cancellationToken);

    private List<string> ResetCore(bool paused)
    {
        var errors = new List<string>();
        void Try(string what, Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (IsPlatformFailure(ex))
            {
                errors.Add($"{what}: {ex.Message}");
            }
        }

        if (_journal.State == JournalState.AwaitingConfirm)
        {
            errors.AddRange(UndoAll());
        }

        var table = _platform.Routes.List().Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
        foreach (var route in _journal.Data.OwnedRoutes.Where(r => table.Contains(r.Key)))
        {
            Try($"경로 {route.Destination}", () => _platform.Routes.Remove(route));
        }

        foreach (var nrpt in _platform.Nrpt.ListOwned())
        {
            Try($"NRPT {nrpt.Namespace}", () => _platform.Nrpt.Remove(nrpt.Namespace));
        }

        foreach (var fw in _platform.Firewall.ListOwned())
        {
            Try($"방화벽 {fw.Name}", () => _platform.Firewall.Remove(fw.Name));
        }

        var host = _platform.Host.ReadHost();
        foreach (var adapter in host.Adapters.Where(a => a.Kind != AdapterKind.Vpn))
        {
            var families = _journal.Data.OwnedMetrics.Where(m => m.AdapterId == adapter.Id).Select(m => m.Family)
                .Concat(new[] { System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.AddressFamily.InterNetworkV6 }.Where(adapter.HasAddress))
                .Distinct();
            foreach (var family in families)
            {
                Try($"메트릭 {adapter.Description} {family}", () => _platform.Metrics.RestoreAutomatic(adapter.Id, family));
            }

            if (adapter.IsUp)
            {
                Try($"DHCP {adapter.Description}", () => _platform.Dhcp.Renew(adapter.Id));
            }
        }

        var reason = errors.Count == 0 ? null : $"기본값 복원 중 오류: {string.Join(" / ", errors)}";
        _journal.Update(_ => new JournalData { State = JournalState.Idle, Paused = paused, LastReason = reason });
        return errors;
    }

    private async Task<HostSnapshot> ResolveDomainsAsync(NetSteerConfig config, HostSnapshot host, List<Issue> warnings, CancellationToken cancellationToken)
    {
        var resolved = new Dictionary<string, IReadOnlyList<System.Net.IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in config.Rules.Where(r => r.Enabled && r.DomainRoutes?.Enabled == true))
        {
            foreach (var domain in RuleTargets.Of(rule).Domains.Where(d => d != "." && !resolved.ContainsKey(d)))
            {
                try
                {
                    resolved[domain] = await _platform.Resolver.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
                }
                catch (System.Net.Sockets.SocketException ex)
                {
                    warnings.Add(Issue.Warning(IssueCode.ResolveFailed, rule.Name, $"{domain} 이름 풀이 실패({ex.SocketErrorCode}). 경로 없이 NRPT만 적용합니다."));
                }
            }
        }

        return host with { ResolvedDomains = resolved };
    }

    private Plan ApplyNrptLock(Plan plan, List<Issue> warnings)
    {
        if (plan.Desired.Nrpt.Count == 0 || !_platform.Nrpt.GroupPolicyNrptPresent())
        {
            return plan;
        }

        var rules = plan.Desired.Nrpt.Select(n => n.Rule).ToHashSet(StringComparer.Ordinal);
        foreach (var rule in rules)
        {
            warnings.Add(Issue.Warning(IssueCode.NrptLocked, rule, "그룹 정책 NRPT가 있어 Windows가 로컬 NRPT를 쓰지 않습니다. 도메인 규칙은 회사 정책으로 불가입니다."));
        }

        return plan with
        {
            Desired = plan.Desired with { Nrpt = [] },
            Rules = [.. plan.Rules.Select(r => rules.Contains(r.Rule) ? r with { State = RuleState.NotPossibleByPolicy, Reason = "그룹 정책 NRPT" } : r)],
        };
    }

    /// <summary>
    /// 확정한 경로가 남에 의해 지워졌는지 센다. 연속 3회면 그 규칙을 멈춘다(설계 "VPN 클라이언트의 경로 복구").
    /// </summary>
    private HashSet<string> TrackRouteRemovals(IReadOnlyList<RouteItem> table, List<Issue> warnings)
    {
        var present = table.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
        var d = _journal.Data;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var stopped = d.StoppedRules.ToHashSet(StringComparer.Ordinal);
        foreach (var route in d.OwnedRoutes.Where(r => !present.Contains(r.Key)))
        {
            var count = d.RouteRemovals.GetValueOrDefault(route.Key) + 1;
            counts[route.Key] = count;
            if (count >= 3)
            {
                stopped.Add(route.Rule);
            }
        }

        foreach (var rule in stopped)
        {
            warnings.Add(Issue.Warning(IssueCode.RouteFight, rule, "다른 프로그램이 이 규칙의 경로를 3회 연속 지워 규칙을 멈췄습니다."));
        }

        _journal.Update(x => x with
        {
            RouteRemovals = counts,
            StoppedRules = [.. stopped],
            OwnedRoutes = [.. x.OwnedRoutes.Where(r => !stopped.Contains(r.Rule))],
        });
        return stopped;
    }

    private ChangeSet SkipRemoteSessionRoutes(ChangeSet changes, List<Issue> warnings)
    {
        var peers = _platform.RemoteSessions.ActiveRemotePeers();
        if (peers.Count == 0)
        {
            return changes;
        }

        var kept = new List<Change>();
        foreach (var change in changes.Changes)
        {
            if (change.Item is RouteItem route && peers.Any(p => route.Destination.Contains(p)))
            {
                warnings.Add(Issue.Warning(IssueCode.RemoteSessionProtected, route.Rule, $"지금 원격 접속이 {route.Destination} 경로를 쓰고 있어 자동 적용에서 건너뛰었습니다. 직접 적용하면 확인 창과 함께 바꿉니다."));
                continue;
            }

            kept.Add(change);
        }

        return new ChangeSet(kept);
    }

    private static List<RouteItem> RoutesAfter(IReadOnlyList<RouteItem> current, ChangeSet changes)
    {
        var routes = current.ToDictionary(r => r.Key, StringComparer.Ordinal);
        foreach (var change in changes.Changes)
        {
            if (change.Item is not RouteItem route)
            {
                continue;
            }

            if (change.Kind == ChangeKind.Remove)
            {
                routes.Remove(route.Key);
            }
            else
            {
                routes[route.Key] = route;
            }
        }

        return [.. routes.Values];
    }

    /// <summary>
    /// 메트릭을 바꿨으면 Windows가 돌려주는 어댑터 목록 순서가 NetSteer 순서를 따르는지 본다(2단계 기능 나).
    /// 어긋나도 통신에는 문제가 없으므로 되돌리지 않고 경고만 남긴다.
    /// </summary>
    private Plan CheckAdapterOrder(HostSnapshot before, Plan plan, ChangeSet changes)
    {
        if (!changes.Changes.Any(c => c.Item is MetricItem))
        {
            return plan;
        }

        var issue = AdapterOrder.Compare(before, plan.Desired, _platform.Host.ReadHost());
        return issue is null ? plan : plan with { Warnings = [.. plan.Warnings, issue] };
    }

        private static bool IsPlatformFailure(Exception ex) =>
        ex is InvalidOperationException or IOException or UnauthorizedAccessException
            or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException;

    /// <summary>NetSteer가 만들어 지금도 남아 있는 항목. Differ의 "지금 상태"다.</summary>
    private DesiredState CurrentOwned(IReadOnlyList<RouteItem> routeTable)
    {
        var table = routeTable.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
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

    private void Commit(IReadOnlyList<RouteItem> routes, IReadOnlyList<MetricItem> metrics) =>
        _journal.Update(d => d with
        {
            State = JournalState.Committed,
            Undo = [],
            ConfirmDeadline = null,
            OwnedRoutes = routes,
            OwnedMetrics = metrics,
            PendingRoutes = [],
            PendingMetrics = [],
            LastReason = null,
        });

    private CycleResult Rollback(Plan? plan, Guid? applyId, string reason)
    {
        var errors = UndoAll();
        var full = errors.Count == 0 ? reason : $"{reason} (되돌리기 중 오류: {string.Join(" / ", errors)})";
        _journal.Update(d => d with
        {
            State = JournalState.RolledBack,
            Undo = [],
            ConfirmDeadline = null,
            PendingRoutes = [],
            PendingMetrics = [],
            LastReason = full,
        });
        return new CycleResult(CycleOutcome.RolledBack, plan, applyId, full) { Warnings = plan?.Warnings ?? [] };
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
            catch (Exception ex) when (IsPlatformFailure(ex))
            {
                errors.Add($"{step.Kind}: {ex.Message}");
            }
        }

        return errors;
    }
}
