using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class PlannerVpnTests
{
    private static HostSnapshot FullTunnel(bool blocksOutside = false) =>
        Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Equip(), ExampleHosts.Vpn()) with
        {
            Vpn = new VpnState { Connected = true, FullTunnel = true, BlocksOutside = blocksOutside },
        };

    private static RuleStatus Status(Plan plan, string rule) => Assert.Single(plan.Rules, r => r.Rule == rule);

    [Fact]
    public void Full_tunnel_vpn_pauses_rules_that_leave_the_tunnel()
    {
        var plan = Planner.Compute(Configs.Example(), FullTunnel(), ProtectedList.Defaults);

        Assert.Equal(RuleState.PausedForVpn, Status(plan, "장비 관리").State);
        Assert.Empty(plan.Desired.Routes);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.PausedForVpn && w.Subject == "장비 관리");
    }

    [Fact]
    public void Rule_explicitly_allowed_outside_vpn_keeps_working()
    {
        var example = Configs.Example();
        var config = example with { Rules = [example.Rules[1] with { AllowOutsideVpn = true }] };

        var plan = Planner.Compute(config, FullTunnel(), ProtectedList.Defaults);

        Assert.Equal(RuleState.Applied, Status(plan, "장비 관리").State);
        Assert.Single(plan.Desired.Routes);
    }

    [Fact]
    public void Full_tunnel_vpn_leaves_primary_metrics_alone()
    {
        var plan = Planner.Compute(Configs.Example(), FullTunnel(), ProtectedList.Defaults);

        Assert.True(plan.PrimaryManagedByVpn);
        Assert.Empty(plan.Desired.Metrics);
    }

    [Fact]
    public void Vpn_that_blocks_outside_traffic_makes_rules_impossible()
    {
        var example = Configs.Example();
        var config = example with { Rules = [example.Rules[1] with { AllowOutsideVpn = true }] };

        var plan = Planner.Compute(config, FullTunnel(blocksOutside: true), ProtectedList.Defaults);

        Assert.Equal(RuleState.NotPossibleByPolicy, Status(plan, "장비 관리").State);
        Assert.Empty(plan.Desired.Routes);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.BlockedByVpnPolicy);
    }

    [Fact]
    public void Vpn_adapter_metric_is_never_planned_even_if_listed_as_primary()
    {
        var example = Configs.Example();
        var config = example with { Primary = example.Primary with { Order = ["vpn", "wifi"] } };

        var plan = Planner.Compute(config, Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Vpn()), ProtectedList.Defaults);

        Assert.DoesNotContain(plan.Desired.Metrics, m => m.AdapterId == Ids.VpnGuid);
    }
}
