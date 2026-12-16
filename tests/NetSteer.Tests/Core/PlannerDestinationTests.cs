using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class PlannerDestinationTests
{
    private static Plan PlanFor(NetSteerConfig config, HostSnapshot host) => Planner.Compute(config, host, ProtectedList.Defaults);

    private static RuleStatus Status(Plan plan, string rule) => Assert.Single(plan.Rules, r => r.Rule == rule);

    [Fact]
    public void Range_rule_routes_prefix_through_network_gateway()
    {
        var plan = PlanFor(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Equip()));

        Assert.Contains(new RouteItem(IpPrefix.Parse("192.168.10.0/24"), Ids.EquipGuid, IPAddress.Parse("192.168.10.1"), Planner.RouteMetric, "장비 관리"), plan.Desired.Routes);
        Assert.Equal(RuleState.Applied, Status(plan, "장비 관리").State);
    }

    [Fact]
    public void Strongly_identified_corp_network_gets_ipv4_and_ipv6_routes()
    {
        var example = Configs.Example();
        var config = example with
        {
            Rules = [example.Rules[0] with { Targets = ["10.0.0.0/8", "fd12::/16", "domain:corp.local"] }],
        };

        var plan = PlanFor(config, Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain()));

        Assert.Contains(plan.Desired.Routes, r => r.Destination == IpPrefix.Parse("10.0.0.0/8") && r.AdapterId == Ids.WiredGuid && Equals(r.NextHop, IPAddress.Parse("10.20.0.1")));
        Assert.Contains(plan.Desired.Routes, r => r.Destination == IpPrefix.Parse("fd12::/16") && Equals(r.NextHop, IPAddress.Parse("fd12:3456::1")));
        Assert.Equal(RuleState.Applied, Status(plan, "사내 서버").State);
    }

    [Fact]
    public void Lookalike_corp_network_is_not_used_and_rule_blocks_when_nothing_else_is_up()
    {
        var plan = PlanFor(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpLookalike()));

        Assert.DoesNotContain(plan.Desired.Routes, r => r.Rule == "사내 서버");
        var block = Assert.Single(plan.Desired.Firewall, f => f.Rule == "사내 서버");
        Assert.Null(block.AppPath);
        Assert.Contains(IpPrefix.Parse("10.0.0.0/8"), block.RemotePrefixes);
        Assert.Equal(RuleState.Blocked, Status(plan, "사내 서버").State);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.WeakIdentification && w.Subject == "사내 서버");
    }

    [Fact]
    public void Fallback_vpn_is_used_without_touching_vpn_routes()
    {
        var plan = PlanFor(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Vpn()));

        var status = Status(plan, "사내 서버");
        Assert.Equal(RuleState.UsingFallback, status.State);
        Assert.Equal("vpn", status.NetworkId);
        Assert.DoesNotContain(plan.Desired.Routes, r => r.AdapterId == Ids.VpnGuid);
        Assert.DoesNotContain(plan.Desired.Metrics, m => m.AdapterId == Ids.VpnGuid);
        Assert.DoesNotContain(plan.Desired.Firewall, f => f.Rule == "사내 서버");
    }

    [Fact]
    public void Rule_falls_back_to_primary_when_network_is_down_and_when_down_is_primary()
    {
        var plan = PlanFor(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi()));

        Assert.Equal(RuleState.NetworkDown, Status(plan, "장비 관리").State);
        Assert.DoesNotContain(plan.Desired.Routes, r => r.Rule == "장비 관리");
        Assert.DoesNotContain(plan.Desired.Firewall, f => f.Rule == "장비 관리");
    }

    [Fact]
    public void Disabled_rule_produces_nothing()
    {
        var example = Configs.Example();
        var config = example with { Rules = [example.Rules[1] with { Enabled = false }] };

        var plan = PlanFor(config, Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Equip()));

        Assert.Empty(plan.Desired.Routes);
        Assert.Equal(RuleState.Disabled, Status(plan, "장비 관리").State);
    }
}
