using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class PlannerDomainTests
{
    private static NetSteerConfig CorpDomainConfig(DomainRouteSettings? routes = null)
    {
        var example = Configs.Example();
        return example with
        {
            Rules = [example.Rules[0] with { Targets = ["domain:corp.local"], DomainRoutes = routes }],
        };
    }

    private static HostSnapshot WithResolved(string domain, params string[] addresses) =>
        Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain()) with
        {
            ResolvedDomains = new Dictionary<string, IReadOnlyList<IPAddress>> { [domain] = [.. addresses.Select(IPAddress.Parse)] },
        };

    [Fact]
    public void Domain_rule_adds_nrpt_entry_with_network_dns()
    {
        var plan = Planner.Compute(CorpDomainConfig(), WithResolved("corp.local"), ProtectedList.Defaults);

        var nrpt = Assert.Single(plan.Desired.Nrpt);
        Assert.Equal("corp.local", nrpt.Namespace);
        Assert.Equal([IPAddress.Parse("10.20.0.10")], nrpt.Servers);
        Assert.Equal("NetSteer:사내 서버", nrpt.DisplayName);
        Assert.Empty(plan.Desired.Routes);   // 경로 만들기는 켜야 동작
    }

    [Fact]
    public void Domain_routes_only_for_addresses_inside_allowed_ranges()
    {
        var routes = new DomainRouteSettings { Enabled = true, AllowedRanges = [IpPrefix.Parse("10.0.0.0/8")] };

        var plan = Planner.Compute(CorpDomainConfig(routes), WithResolved("corp.local", "10.30.1.5", "203.0.113.7"), ProtectedList.Defaults);

        var route = Assert.Single(plan.Desired.Routes);
        Assert.Equal(IpPrefix.Parse("10.30.1.5/32"), route.Destination);
        Assert.Equal(Ids.WiredGuid, route.AdapterId);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.DomainRouteExcluded && w.Message.Contains("203.0.113.7", StringComparison.Ordinal));
    }

    [Fact]
    public void Domain_routes_skip_dns_server_vpn_server_and_primary_gateway()
    {
        var routes = new DomainRouteSettings { Enabled = true, AllowedRanges = [IpPrefix.Parse("0.0.0.0/0")] };
        var host = WithResolved("corp.local", "10.20.0.10", "198.51.100.9", "192.168.0.1", "10.30.1.5") with
        {
            Vpn = new VpnState { ServerAddresses = [IPAddress.Parse("198.51.100.9")] },
        };

        var plan = Planner.Compute(CorpDomainConfig(routes), host, ProtectedList.Defaults);

        Assert.Equal([IpPrefix.Parse("10.30.1.5/32")], plan.Desired.Routes.Select(r => r.Destination));
    }

    [Fact]
    public void Domain_routes_stop_at_the_limit()
    {
        var routes = new DomainRouteSettings { Enabled = true, AllowedRanges = [IpPrefix.Parse("10.0.0.0/8")] };
        var addresses = Enumerable.Range(1, 33).Select(i => $"10.30.0.{i}").ToArray();

        var plan = Planner.Compute(CorpDomainConfig(routes), WithResolved("corp.local", addresses), ProtectedList.Defaults);

        Assert.Equal(32, plan.Desired.Routes.Count);
        Assert.DoesNotContain(plan.Desired.Routes, r => r.Destination == IpPrefix.Parse("10.30.0.33/32"));
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.DomainRouteLimit);
    }

    [Fact]
    public void Domain_stays_pinned_to_corp_dns_while_rule_is_blocked()
    {
        var plan = Planner.Compute(CorpDomainConfig(), Hosts.Of(ExampleHosts.HomeWifi()), ProtectedList.Defaults);

        var nrpt = Assert.Single(plan.Desired.Nrpt);
        Assert.Equal([IPAddress.Parse("10.20.0.10")], nrpt.Servers);
        Assert.Equal(RuleState.Blocked, Assert.Single(plan.Rules).State);
    }
}
