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

        return new Plan
        {
            Desired = new DesiredState { Metrics = _metrics, Routes = _routes, Nrpt = _nrpt, Firewall = _firewall },
            Rules = _statuses,
            PrimaryNetworkId = primary,
            Matches = _matches,
            Warnings = _warnings,
            Refusals = _refusals,
        };
    }

    private string? PlanPrimary()
    {
        var primary = _config.Primary.Order.FirstOrDefault(id => Connected(id) is not null);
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

        if (rule.Type == RuleType.Destination && rule.Action == RuleAction.Route)
        {
            PlanDestinationRoute(rule, RuleTargets.Of(rule));
        }
    }

    private void PlanDestinationRoute(Rule rule, RuleTargets targets)
    {
        var (exit, networkId, usingFallback) = ChooseExit(rule);
        if (exit is not null)
        {
            if (!IsReadOnly(networkId))
            {
                AddRoutes(rule, targets.Prefixes, exit.Adapter);
            }

            _statuses.Add(new RuleStatus(rule.Name, usingFallback ? RuleState.UsingFallback : RuleState.Applied, networkId, null));
            return;
        }

        if (rule.WhenDown == WhenDown.Block)
        {
            _firewall.Add(new FirewallItem(FirewallItem.NamePrefix + rule.Name, null, null, targets.Prefixes, rule.Name));
            _statuses.Add(new RuleStatus(rule.Name, RuleState.Blocked, null, "사용할 네트워크가 모두 없어 막았습니다."));
            return;
        }

        _statuses.Add(new RuleStatus(rule.Name, RuleState.NetworkDown, null, "사용할 네트워크가 없어 대표망으로 나갑니다."));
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

    private AdapterMatch? Connected(string networkId)
    {
        var all = _matches.Where(m => m.NetworkId == networkId).ToList();
        return all.FirstOrDefault(m => m.Strong) ?? all.FirstOrDefault();
    }

    private bool IsReadOnly(string? networkId) =>
        networkId is not null && _networks.TryGetValue(networkId, out var n) && (n.ReadOnly || n.Kind == NetworkKind.Vpn);

    private int OtherMetric(string? networkId)
    {
        var index = networkId is null ? -1 : _config.Primary.Order.ToList().IndexOf(networkId);
        return index < 0 ? Planner.UnlistedMetric : Planner.OtherMetricBase + (index * Planner.OtherMetricStep);
    }
}
