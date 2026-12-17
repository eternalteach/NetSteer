using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class PlannerAppTests
{
    private static RuleStatus Status(Plan plan, string rule) => Assert.Single(plan.Rules, r => r.Rule == rule);

    [Fact]
    public void App_deny_rule_blocks_app_on_that_network_adapter()
    {
        var plan = Planner.Compute(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Tether()), ProtectedList.Defaults);

        var block = Assert.Single(plan.Desired.Firewall, f => f.Rule == "파일 동기화 앱");
        Assert.Equal(@"C:\Tools\sync.exe", block.AppPath);
        Assert.Equal(Ids.TetherGuid, block.AdapterId);
        Assert.Empty(block.RemotePrefixes);
        Assert.Equal(RuleState.Applied, Status(plan, "파일 동기화 앱").State);
    }

    [Fact]
    public void App_deny_rule_does_nothing_while_that_network_is_absent()
    {
        var plan = Planner.Compute(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi()), ProtectedList.Defaults);

        Assert.DoesNotContain(plan.Desired.Firewall, f => f.Rule == "파일 동기화 앱");
        Assert.Equal(RuleState.NetworkDown, Status(plan, "파일 동기화 앱").State);
    }

    [Fact]
    public void App_route_rule_needs_the_driver()
    {
        var plan = Planner.Compute(Configs.Example(), Hosts.Of(ExampleHosts.HomeWifi()), ProtectedList.Defaults);

        Assert.Equal(RuleState.DriverRequired, Status(plan, "화상 회의 앱").State);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.DriverRequired && w.Subject == "화상 회의 앱");
    }

    [Fact]
    public void Locked_firewall_turns_block_rules_off_and_says_why()
    {
        var host = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Tether()) with { FirewallLocalRulesApply = false };

        var plan = Planner.Compute(Configs.Example(), host, ProtectedList.Defaults);

        Assert.Empty(plan.Desired.Firewall);
        Assert.Equal(RuleState.NotPossibleByPolicy, Status(plan, "파일 동기화 앱").State);
        Assert.Equal(RuleState.NotPossibleByPolicy, Status(plan, "사내 서버").State);
        Assert.Contains(plan.Warnings, w => w.Code == IssueCode.FirewallLocked);
    }
}
