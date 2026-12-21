using System.Net.Sockets;
using NetSteer.Core;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

/// <summary>2단계 기능 가: 1순위 망은 지정 대역만 쓰고 나머지 트래픽은 2·3순위 망으로.</summary>
public class PlannerRangesOnlyTests
{
    /// <summary>설계 예시(대표망 순서 wifi → corp → tether)에서 wifi를 "지정 대역만"으로 바꾸고 그 망으로 보내는 대역 규칙을 더한다.</summary>
    private static NetSteerConfig WifiRangesOnly(bool withRule = true)
    {
        var config = Configs.Example();
        var rules = withRule
            ? config.Rules.Append(new Rule
            {
                Name = "집 프린터",
                Type = RuleType.Destination,
                Targets = ["192.168.0.0/24"],
                Action = RuleAction.Route,
                Use = "wifi",
            }).ToList()
            : config.Rules.ToList();
        return config with
        {
            Networks = [.. config.Networks.Select(n => n.Id == "wifi" ? n with { RangesOnly = true } : n)],
            Rules = rules,
        };
    }

    private static HostSnapshot WifiCorpTether() => Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain(), ExampleHosts.Tether());

    [Fact]
    public void Ranges_only_network_is_skipped_as_primary_and_gets_an_unlisted_metric()
    {
        var plan = Planner.Compute(WifiRangesOnly(), WifiCorpTether(), ProtectedList.Defaults);

        Assert.Equal("corp", plan.PrimaryNetworkId);
        Assert.Contains(new MetricItem(Ids.WiredGuid, AddressFamily.InterNetwork, Planner.PrimaryMetric), plan.Desired.Metrics);
        var wifi = Assert.Single(plan.Desired.Metrics, m => m.AdapterId == Ids.WifiGuid && m.Family == AddressFamily.InterNetwork);
        Assert.True(wifi.Metric >= Planner.UnlistedMetric);
        var tether = Assert.Single(plan.Desired.Metrics, m => m.AdapterId == Ids.TetherGuid && m.Family == AddressFamily.InterNetwork);
        Assert.True(tether.Metric < wifi.Metric);
        Assert.Empty(plan.Refusals);
    }

    [Fact]
    public void Range_rules_still_use_the_ranges_only_network()
    {
        var plan = Planner.Compute(WifiRangesOnly(), WifiCorpTether(), ProtectedList.Defaults);

        Assert.Contains(plan.Desired.Routes, r => r.Destination == IpPrefix.Parse("192.168.0.0/24") && r.AdapterId == Ids.WifiGuid);
        Assert.Contains(plan.Rules, s => s.Rule == "집 프린터" && s.State == RuleState.Applied);
    }

    [Fact]
    public void Third_network_becomes_primary_when_second_is_down()
    {
        var plan = Planner.Compute(WifiRangesOnly(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Tether()), ProtectedList.Defaults);

        Assert.Equal("tether", plan.PrimaryNetworkId);
        Assert.DoesNotContain(plan.Warnings, w => w.Code == IssueCode.RangesOnlyLastExit);
    }

    [Fact]
    public void Ranges_only_network_left_alone_is_the_last_exit_with_a_warning()
    {
        var plan = Planner.Compute(WifiRangesOnly(), Hosts.Of(ExampleHosts.HomeWifi()), ProtectedList.Defaults);

        Assert.Null(plan.PrimaryNetworkId);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.RangesOnlyLastExit && w.Subject == "wifi");
        Assert.Empty(plan.Refusals);   // 기본 경로는 지우지 않는다. 그 망이 마지막 출구가 된다.
    }

    [Fact]
    public void Ranges_only_network_without_any_range_rule_is_warned()
    {
        var plan = Planner.Compute(WifiRangesOnly(withRule: false), WifiCorpTether(), ProtectedList.Defaults);

        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.RangesOnlyUnused && w.Subject == "wifi");
    }

    [Fact]
    public void Ranges_only_is_read_and_written_in_json()
    {
        var config = WifiRangesOnly();

        var json = ConfigSerializer.Serialize(config);
        var back = ConfigSerializer.Parse(json);

        Assert.Contains("\"rangesOnly\": true", json, StringComparison.Ordinal);
        Assert.True(back.Networks.Single(n => n.Id == "wifi").RangesOnly);
        Assert.False(back.Networks.Single(n => n.Id == "corp").RangesOnly);
    }
}
