using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;

namespace NetSteer.Core.Planning;

internal sealed class PlanBuilder
{
    private readonly NetSteerConfig _config;
    private readonly HostSnapshot _host;
    private readonly ProtectedList _protected;
    private readonly IReadOnlyList<AdapterMatch> _matches;
    private readonly Dictionary<string, NetworkProfile> _networks;

    private readonly List<MetricItem> _metrics = [];
    private readonly List<RouteItem> _routes = [];
    private readonly List<NrptItem> _nrpt = [];
    private readonly List<FirewallItem> _firewall = [];
    private readonly List<RuleStatus> _statuses = [];
    private readonly List<Issue> _warnings = [];
    private readonly List<Issue> _refusals = [];
    private AdapterMatch? _primary;

    public PlanBuilder(NetSteerConfig config, HostSnapshot host, ProtectedList protectedList)
    {
        _config = config;
        _host = host;
        _protected = protectedList;
        _matches = NetworkMatcher.Match(config, host);
        _networks = config.Networks.GroupBy(n => n.Id, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
    }

    public Plan Build()
    {
        var primary = PlanPrimary();
        foreach (var rule in _config.Rules)
        {
            PlanRule(rule);
        }

        var desired = new DesiredState { Metrics = _metrics, Routes = _routes, Nrpt = _nrpt, Firewall = _firewall };
        _refusals.AddRange(Guardrails.Check(desired, _host, _protected));

        return new Plan
        {
            Desired = desired,
            Rules = _statuses,
            PrimaryNetworkId = primary,
            PrimaryManagedByVpn = _host.Vpn.TunnelsEverything,
            Matches = _matches,
            Warnings = _warnings,
            Refusals = _refusals,
        };
    }

    private string? PlanPrimary()
    {
        var primary = PrimaryCandidates().FirstOrDefault(id => Connected(id) is not null);
        WarnRangesOnly(primary);
        _primary = primary is null ? null : Connected(primary);
        if (_host.Vpn.TunnelsEverything)
        {
            return primary;   // 전체 터널 VPN이 기본 경로를 가져갔으므로 대표망 메트릭은 건드리지 않는다
        }

        foreach (var match in _matches.Where(m => m.Adapter.Kind != AdapterKind.Vpn && !IsReadOnly(m.NetworkId)))
        {
            var metric = primary is not null && match.NetworkId == primary ? Planner.PrimaryMetric : OtherMetric(match.NetworkId);
            foreach (var family in Planner.Families(_config).Where(match.Adapter.HasAddress))
            {
                _metrics.Add(new MetricItem(match.Adapter.Id, family, metric));
            }
        }

        return primary;
    }

    private void PlanRule(Rule rule)
    {
        if (!rule.Enabled)
        {
            _statuses.Add(new RuleStatus(rule.Name, RuleState.Disabled, null, null));
            return;
        }

        var targets = RuleTargets.Of(rule);
        switch (rule.Type, rule.Action)
        {
            case (RuleType.Destination, RuleAction.Route):
                PlanDestinationRoute(rule, targets);
                break;
            case (_, RuleAction.Deny):
                PlanDeny(rule, targets);
                break;
            case (RuleType.App, RuleAction.Route):
                // 앱 출구 지정은 WFP 드라이버(2단계)가 있어야 한다. 1단계에서는 상태로만 알린다.
                _warnings.Add(Issue.Warning(IssueCode.DriverRequired, rule.Name, "앱을 특정 망으로 보내려면 앱별 경로 드라이버가 필요합니다. 지금은 차단 규칙만 동작합니다."));
                _statuses.Add(new RuleStatus(rule.Name, RuleState.DriverRequired, rule.Use, "앱별 경로 드라이버가 필요합니다."));
                break;
        }
    }

    /// <summary>"이 망 사용 금지": 그 망 어댑터에서 앱(또는 대역)으로 가는 통신을 영구 방화벽 규칙으로 막는다.</summary>
    private void PlanDeny(Rule rule, RuleTargets targets)
    {
        var match = Connected(rule.Use);
        if (match is null)
        {
            _statuses.Add(new RuleStatus(rule.Name, RuleState.NetworkDown, rule.Use, "그 망이 연결되어 있지 않습니다."));
            return;
        }

        var items = rule.Type == RuleType.App
            ? targets.Apps.Select((app, i) => new FirewallItem(FirewallName(rule, i), app, match.Adapter.Id, [], rule.Name)).ToList()
            : [new FirewallItem(FirewallName(rule, 0), null, match.Adapter.Id, targets.Prefixes, rule.Name)];
        if (AddFirewall(rule, items))
        {
            _statuses.Add(new RuleStatus(rule.Name, RuleState.Applied, rule.Use, null));
        }
    }

    private static string FirewallName(Rule rule, int index) =>
        index == 0 ? FirewallItem.NamePrefix + rule.Name : $"{FirewallItem.NamePrefix}{rule.Name} #{index + 1}";

    /// <summary>로컬 방화벽 규칙이 그룹 정책으로 막혀 있으면 넣지 않고 상태로 알린다.</summary>
    private bool AddFirewall(Rule rule, IReadOnlyList<FirewallItem> items)
    {
        if (!_host.FirewallLocalRulesApply)
        {
            _warnings.Add(Issue.Warning(IssueCode.FirewallLocked, rule.Name, "그룹 정책이 로컬 방화벽 규칙을 막고 있어 차단을 넣지 못했습니다."));
            _statuses.Add(new RuleStatus(rule.Name, RuleState.NotPossibleByPolicy, null, "회사 정책으로 로컬 방화벽 규칙을 쓸 수 없습니다."));
            return false;
        }

        _firewall.AddRange(items);
        return true;
    }

    private void PlanDestinationRoute(Rule rule, RuleTargets targets)
    {
        var (exit, networkId, usingFallback) = ChooseExit(rule);
        if (exit is not null && !IsReadOnly(networkId) && LeavesVpn(rule))
        {
            return;
        }

        if (exit is not null)
        {
            AddNrpt(rule, targets.Domains, networkId!, exit.Adapter);
            if (!IsReadOnly(networkId))
            {
                AddRoutes(rule, targets.Prefixes, exit.Adapter);
                AddDomainRoutes(rule, targets.Domains, exit.Adapter);
            }

            _statuses.Add(new RuleStatus(rule.Name, usingFallback ? RuleState.UsingFallback : RuleState.Applied, networkId, null));
            return;
        }

        if (rule.WhenDown == WhenDown.Block)
        {
            // 도메인은 막힌 동안에도 그 망의 DNS로만 묻게 둬서 이름이 공용 DNS로 새지 않게 한다.
            AddNrpt(rule, targets.Domains, rule.Use, null);
            if (targets.Prefixes.Count == 0
                || AddFirewall(rule, [new FirewallItem(FirewallName(rule, 0), null, null, targets.Prefixes, rule.Name)]))
            {
                _statuses.Add(new RuleStatus(rule.Name, RuleState.Blocked, null, "사용할 네트워크가 모두 없어 막았습니다."));
            }

            return;
        }

        _statuses.Add(new RuleStatus(rule.Name, RuleState.NetworkDown, null, "사용할 네트워크가 없어 대표망으로 나갑니다."));
    }

    /// <summary>
    /// VPN 밖으로 나가는 규칙을 막아야 하는지. "VPN 외 통신 차단"이면 불가, 전체 터널·항상 켜짐이면
    /// 정책이 명시적으로 허용한 규칙만 남긴다(보안 설계 4번).
    /// </summary>
    private bool LeavesVpn(Rule rule)
    {
        if (_host.Vpn.Connected && _host.Vpn.BlocksOutside)
        {
            _warnings.Add(Issue.Warning(IssueCode.BlockedByVpnPolicy, rule.Name, "회사 VPN이 VPN 밖 통신을 막고 있어 이 규칙은 동작할 수 없습니다."));
            _statuses.Add(new RuleStatus(rule.Name, RuleState.NotPossibleByPolicy, null, "회사 VPN 정책으로 불가합니다."));
            return true;
        }

        if (_host.Vpn.TunnelsEverything && !rule.AllowOutsideVpn)
        {
            _warnings.Add(Issue.Warning(IssueCode.PausedForVpn, rule.Name, "전체 터널 VPN이 연결된 동안 VPN 밖으로 보내는 이 규칙을 멈췄습니다."));
            _statuses.Add(new RuleStatus(rule.Name, RuleState.PausedForVpn, null, "VPN 연결 중 멈춤."));
            return true;
        }

        return false;
    }

    /// <summary>1순위, 대체 네트워크 순서로 쓸 수 있는 출구를 찾는다. 사내 트래픽 출구는 강한 식별이 필요하다.</summary>
    private (AdapterMatch? Exit, string? NetworkId, bool UsingFallback) ChooseExit(Rule rule)
    {
        var candidates = rule.Fallback is null ? [rule.Use] : new[] { rule.Use, rule.Fallback };
        for (var i = 0; i < candidates.Length; i++)
        {
            var match = Connected(candidates[i]);
            if (match is null)
            {
                continue;
            }

            if (NeedsStrong(rule, candidates[i]) && !match.Strong)
            {
                _warnings.Add(Issue.Warning(IssueCode.WeakIdentification, rule.Name,
                    $"'{candidates[i]}' 망을 도메인 인증이나 게이트웨이 MAC으로 확인하지 못해 사내 규칙의 출구로 쓰지 않았습니다."));
                continue;
            }

            return (match, candidates[i], i > 0);
        }

        return (null, null, false);
    }

    /// <summary>강한 식별이 필요한 망: 강한 식별 방법을 정해 둔 망이거나, 새면 안 되는("막음") 규칙의 출구.</summary>
    private bool NeedsStrong(Rule rule, string networkId) =>
        rule.WhenDown == WhenDown.Block
        || (_networks.TryGetValue(networkId, out var network) && network.Match.Trust != MatchTrust.None);

    private void AddRoutes(Rule rule, IEnumerable<IpPrefix> prefixes, AdapterState adapter)
    {
        foreach (var prefix in prefixes)
        {
            if (prefix.Family == System.Net.Sockets.AddressFamily.InterNetworkV6 && !_config.Options.Ipv6)
            {
                continue;
            }

            if (!adapter.HasAddress(prefix.Family))
            {
                _warnings.Add(Issue.Warning(IssueCode.InvalidTarget, rule.Name, $"{prefix}: 출구 어댑터에 이 주소 체계의 주소가 없습니다."));
                continue;
            }

            _routes.Add(new RouteItem(prefix, adapter.Id, adapter.Gateway(prefix.Family), Planner.RouteMetric, rule.Name));
        }
    }

    private void AddNrpt(Rule rule, IReadOnlyList<string> domains, string networkId, AdapterState? exit)
    {
        if (domains.Count == 0)
        {
            return;
        }

        var configured = _networks.TryGetValue(networkId, out var network) ? network.Dns : [];
        var servers = configured.Count > 0 ? configured : exit?.DnsServers ?? [];
        if (servers.Count == 0)
        {
            _warnings.Add(Issue.Warning(IssueCode.InvalidValue, rule.Name, $"'{networkId}' 망의 DNS 서버를 알 수 없어 도메인 규칙을 넣지 않았습니다."));
            return;
        }

        foreach (var domain in domains)
        {
            _nrpt.Add(new NrptItem(domain, servers, rule.Name));
        }
    }

    /// <summary>해석된 IP를 /32·/128 경로로. 허용 대역 안, 보호 주소 밖, 규칙당 상한까지만(보안 설계 8번).</summary>
    private void AddDomainRoutes(Rule rule, IReadOnlyList<string> domains, AdapterState exit)
    {
        if (rule.DomainRoutes is not { Enabled: true } settings || domains.Count == 0)
        {
            return;
        }

        var excluded = ExcludedFromDomainRoutes();
        var added = new HashSet<IpPrefix>();
        foreach (var domain in domains)
        {
            if (!_host.ResolvedDomains.TryGetValue(domain, out var addresses))
            {
                continue;
            }

            foreach (var address in addresses)
            {
                var host = IpPrefix.Host(address);
                if (excluded.Contains(host.Network) || !settings.AllowedRanges.Any(r => r.Contains(host.Network)))
                {
                    _warnings.Add(Issue.Warning(IssueCode.DomainRouteExcluded, rule.Name, $"{domain}의 {host.Network}는 허용 대역 밖이거나 보호 주소라 경로를 만들지 않았습니다."));
                    continue;
                }

                if (added.Count >= settings.MaxRoutes)
                {
                    _warnings.Add(Issue.Warning(IssueCode.DomainRouteLimit, rule.Name, $"도메인 경로가 상한 {settings.MaxRoutes}개를 넘어 나머지는 만들지 않았습니다."));
                    return;
                }

                if (added.Add(host))
                {
                    AddRoutes(rule, [host], exit);
                }
            }
        }
    }

    private HashSet<System.Net.IPAddress> ExcludedFromDomainRoutes()
    {
        var excluded = new HashSet<System.Net.IPAddress>(_host.Vpn.ServerAddresses);
        foreach (var adapter in _host.Adapters)
        {
            excluded.UnionWith(adapter.DnsServers);
        }

        foreach (var network in _config.Networks)
        {
            excluded.UnionWith(network.Dns);
        }

        if (_primary is not null)
        {
            excluded.UnionWith(_primary.Adapter.Gateways);
        }

        return excluded;
    }

    private AdapterMatch? Connected(string networkId)
    {
        var all = _matches.Where(m => m.NetworkId == networkId).ToList();
        return all.FirstOrDefault(m => m.Strong) ?? all.FirstOrDefault();
    }

    private bool IsReadOnly(string? networkId) =>
        networkId is not null && _networks.TryGetValue(networkId, out var n) && (n.ReadOnly || n.Kind == NetworkKind.Vpn);

    /// <summary>대표망 순서에서 "지정 대역만" 망을 뺀 것.</summary>
    private List<string> PrimaryCandidates() =>
        [.. _config.Primary.Order.Where(id => !(_networks.TryGetValue(id, out var n) && n.RangesOnly))];

    /// <summary>
    /// 대표망 순서의 망은 100부터, 그 밖의 망("지정 대역만" 포함)은 망 목록 순서대로 500부터, 어떤 망에도 맞지 않는 어댑터는 900.
    /// Windows 10부터 어댑터 목록 순서도 인터페이스 메트릭을 따르므로 이 값이 PC 전체의 어댑터 순서가 된다.
    /// </summary>
    private int OtherMetric(string? networkId)
    {
        if (networkId is null)
        {
            return Planner.UnmanagedMetric;
        }

        var index = PrimaryCandidates().IndexOf(networkId);
        if (index >= 0)
        {
            return Planner.OtherMetricBase + (index * Planner.OtherMetricStep);
        }

        var listed = _config.Networks.Select(n => n.Id).ToList().IndexOf(networkId);
        return Math.Min(Planner.UnlistedMetric + (Math.Max(listed, 0) * Planner.OtherMetricStep), Planner.UnmanagedMetric - Planner.OtherMetricStep);
    }

    private void WarnRangesOnly(string? primary)
    {
        foreach (var network in _config.Networks.Where(n => n.RangesOnly))
        {
            var used = _config.Rules.Any(r => r.Enabled && r.Type == RuleType.Destination && r.Action == RuleAction.Route
                && (r.Use == network.Id || r.Fallback == network.Id));
            if (!used)
            {
                _warnings.Add(Issue.Warning(IssueCode.RangesOnlyUnused, network.Id,
                    $"'{network.Name}' 망은 지정 대역만 쓰도록 했지만 이 망으로 보내는 대역 규칙이 없습니다."));
            }

            if (primary is null && Connected(network.Id) is not null)
            {
                _warnings.Add(Issue.Warning(IssueCode.RangesOnlyLastExit, network.Id,
                    $"다른 망이 모두 끊겨 나머지 트래픽도 '{network.Name}' 망으로 나갑니다."));
            }
        }
    }
}
