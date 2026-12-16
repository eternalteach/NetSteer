using System.Net.Sockets;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class PlannerPrimaryTests
{
    [Fact]
    public void First_connected_network_in_order_becomes_primary_with_lowest_metric_on_both_families()
    {
        var host = Hosts.Of(
            Hosts.Wired(Ids.Wired, "10.20.3.4/16", "10.20.0.1", NlaCategory.DomainAuthenticated),
            Hosts.Wifi(Ids.Wifi, "HOME-5G", "192.168.0.20/24", "192.168.0.1", "2001:db8:1::20/64", "fe80::1"));
        var config = Configs.Example();   // 대표망 순서: wifi → corp → tether

        var plan = Planner.Compute(config, host, ProtectedList.Defaults);

        Assert.Equal("wifi", plan.PrimaryNetworkId);
        Assert.Contains(new MetricItem(Ids.WifiGuid, AddressFamily.InterNetwork, Planner.PrimaryMetric), plan.Desired.Metrics);
        Assert.Contains(new MetricItem(Ids.WifiGuid, AddressFamily.InterNetworkV6, Planner.PrimaryMetric), plan.Desired.Metrics);
        var wiredV4 = Assert.Single(plan.Desired.Metrics, m => m.AdapterId == Ids.WiredGuid && m.Family == AddressFamily.InterNetwork);
        Assert.True(wiredV4.Metric > Planner.PrimaryMetric);
        Assert.Empty(plan.Refusals);
    }

    [Fact]
    public void Next_network_in_order_is_primary_when_first_is_not_connected()
    {
        var host = Hosts.Of(Hosts.Wired(Ids.Wired, "10.20.3.4/16", "10.20.0.1", NlaCategory.DomainAuthenticated));

        var plan = Planner.Compute(Configs.Example(), host, ProtectedList.Defaults);

        Assert.Equal("corp", plan.PrimaryNetworkId);
        Assert.Contains(new MetricItem(Ids.WiredGuid, AddressFamily.InterNetwork, Planner.PrimaryMetric), plan.Desired.Metrics);
    }
}
