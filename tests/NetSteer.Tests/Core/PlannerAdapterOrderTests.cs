using System.Net.Sockets;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

/// <summary>2단계 기능 나: NetSteer 기준으로 PC 전체 어댑터 순서(인터페이스 메트릭)를 맞춘다.</summary>
public class PlannerAdapterOrderTests
{
    private static readonly Guid VEthernet = Guid.Parse("aaaaaaaa-0000-0000-0000-0000000000e1");

    /// <summary>어떤 망에도 맞지 않는 Hyper-V 가상 어댑터(자동 메트릭 15라 그대로 두면 앞에 온다).</summary>
    private static AdapterState HyperV() =>
        Hosts.Wired(VEthernet.ToString(), "172.30.0.1/20", "172.30.0.254", mac: "00-15-5D-00-00-01", description: "Hyper-V Virtual Ethernet Adapter", metric: 15)
            with { Luid = 9, Gateways = [] };

    private static NetSteerConfig Config() => Configs.Example();   // 대표망 순서 wifi → corp → tether, equip은 순서에 없음

    [Fact]
    public void Unmanaged_adapter_goes_after_every_network_on_each_family_it_has()
    {
        var plan = Planner.Compute(Config(), Hosts.Of(ExampleHosts.HomeWifi(), HyperV()), ProtectedList.Defaults);

        Assert.Contains(new MetricItem(VEthernet, AddressFamily.InterNetwork, Planner.UnmanagedMetric), plan.Desired.Metrics);
        Assert.DoesNotContain(plan.Desired.Metrics, m => m.AdapterId == VEthernet && m.Family == AddressFamily.InterNetworkV6);
    }

    [Fact]
    public void Networks_outside_the_primary_order_follow_the_network_list_order()
    {
        var config = Config() with
        {
            Networks = [.. Config().Networks.Select(n => n.Id == "tether" ? n with { RangesOnly = true } : n)],
        };
        var host = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Equip(), ExampleHosts.Tether(), HyperV());

        var plan = Planner.Compute(config, host, ProtectedList.Defaults);

        int V4(Guid id) => plan.Desired.Metrics.Single(m => m.AdapterId == id && m.Family == AddressFamily.InterNetwork).Metric;
        // equip(망 목록 2번째)과 tether(4번째, 지정 대역만)는 둘 다 순서 밖: 망 목록 순서대로, 둘 다 모르는 어댑터보다 앞
        Assert.Equal(Planner.PrimaryMetric, V4(Ids.WifiGuid));
        Assert.True(V4(Ids.EquipGuid) >= Planner.UnlistedMetric);
        Assert.True(V4(Ids.EquipGuid) < V4(Ids.TetherGuid));
        Assert.True(V4(Ids.TetherGuid) < Planner.UnmanagedMetric);
        Assert.Equal(Planner.UnmanagedMetric, V4(VEthernet));
    }

    [Fact]
    public void Vpn_and_down_adapters_are_not_touched()
    {
        var down = HyperV() with { IsUp = false };
        var plan = Planner.Compute(Config(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Vpn(), down), ProtectedList.Defaults);

        Assert.DoesNotContain(plan.Desired.Metrics, m => m.AdapterId == Ids.VpnGuid);
        Assert.DoesNotContain(plan.Desired.Metrics, m => m.AdapterId == VEthernet);
    }

    [Fact]
    public void Nothing_is_pinned_while_a_full_tunnel_vpn_is_connected()
    {
        var host = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Vpn(), HyperV()) with
        {
            Vpn = new VpnState { Connected = true, FullTunnel = true },
        };

        var plan = Planner.Compute(Config(), host, ProtectedList.Defaults);

        Assert.Empty(plan.Desired.Metrics);
    }

    [Fact]
    public void Both_families_of_an_adapter_get_the_same_metric()
    {
        var host = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain(), ExampleHosts.Tether(), ExampleHosts.Equip(), HyperV());

        var plan = Planner.Compute(Config(), host, ProtectedList.Defaults);

        foreach (var adapter in plan.Desired.Metrics.GroupBy(m => m.AdapterId))
        {
            Assert.Single(adapter.Select(m => m.Metric).Distinct());
        }
    }

    [Fact]
    public void Expected_order_puts_pinned_adapters_by_planned_metric_and_untouched_ones_by_current_metric()
    {
        var host = Hosts.Of(HyperV(), ExampleHosts.Tether(), ExampleHosts.Vpn(), ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain());
        var plan = Planner.Compute(Config(), host, ProtectedList.Defaults);

        var expected = AdapterOrder.Expected(host, plan.Desired);

        // VPN은 메트릭 1 그대로라 맨 앞, 그다음 wifi(5) → corp(100) → tether(110) → Hyper-V(900)
        Assert.Equal([Ids.VpnGuid, Ids.WifiGuid, Ids.WiredGuid, Ids.TetherGuid, VEthernet], expected);
    }

    [Fact]
    public void Compare_warns_only_when_windows_lists_adapters_in_another_order()
    {
        var expected = new[] { Ids.WifiGuid, Ids.WiredGuid, VEthernet };
        var same = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain(), HyperV());
        var swapped = Hosts.Of(ExampleHosts.CorpOnDomain(), ExampleHosts.HomeWifi(), HyperV());

        Assert.Null(AdapterOrder.Compare(expected, same));
        var issue = AdapterOrder.Compare(expected, swapped);
        Assert.NotNull(issue);
        Assert.Equal(IssueCode.AdapterOrderMismatch, issue.Code);
    }

    [Fact]
    public void Compare_ignores_adapters_windows_did_not_list_and_extra_ones_it_did()
    {
        var expected = new[] { Ids.WifiGuid, Ids.WiredGuid, Ids.TetherGuid };
        var actual = Hosts.Of(ExampleHosts.Vpn(), ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain());

        Assert.Null(AdapterOrder.Compare(expected, actual));
    }
}
