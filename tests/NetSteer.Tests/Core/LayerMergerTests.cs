using NetSteer.Core.Configuration;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class LayerMergerTests
{
    private static readonly PolicyLocks AllowLocal = new() { AllowLocalRules = true };

    private static Rule Local(string name, params string[] targets) =>
        new() { Name = name, Targets = targets, Use = "wifi" };

    [Fact]
    public void Policy_rules_come_first_and_allowed_local_rules_follow()
    {
        var local = new LocalLayer { Rules = [Local("내 NAS", "192.168.50.0/24")] };

        var result = LayerMerger.Merge(Configs.Example(), AllowLocal, local);

        Assert.Equal(["사내 서버", "장비 관리", "화상 회의 앱", "파일 동기화 앱", "내 NAS"], result.Config.Rules.Select(r => r.Name));
        Assert.Equal(4, result.LockedRules.Count);
        Assert.DoesNotContain("내 NAS", result.LockedRules);
        Assert.Empty(result.Warnings);
    }

    [Theory]
    [InlineData("10.20.0.0/16")]           // 정책의 10.0.0.0/8과 겹침
    [InlineData("domain:CORP.local")]
    public void Local_rule_touching_a_policy_target_is_dropped_with_warning(string target)
    {
        var local = new LocalLayer { Rules = [Local("내 규칙", target)] };

        var result = LayerMerger.Merge(Configs.Example(), AllowLocal, local);

        Assert.DoesNotContain(result.Config.Rules, r => r.Name == "내 규칙");
        Assert.Contains(result.Warnings, w => w.Code == IssueCode.LocalRuleOverridden && w.Subject == "내 규칙");
    }

    [Fact]
    public void Local_app_rule_for_same_app_is_dropped()
    {
        var local = new LocalLayer { Rules = [new Rule { Name = "내 앱", Type = RuleType.App, Action = RuleAction.Deny, Targets = [@"c:\tools\SYNC.exe"], Use = "wifi" }] };

        var result = LayerMerger.Merge(Configs.Example(), AllowLocal, local);

        Assert.DoesNotContain(result.Config.Rules, r => r.Name == "내 앱");
    }

    [Fact]
    public void Local_rules_are_ignored_when_policy_locks_them()
    {
        var local = new LocalLayer { Rules = [Local("내 NAS", "192.168.50.0/24")] };

        var result = LayerMerger.Merge(Configs.Example(), new PolicyLocks { AllowLocalRules = false }, local);

        Assert.Equal(4, result.Config.Rules.Count);
        Assert.Contains(result.Warnings, w => w.Code == IssueCode.LocalRulesNotAllowed);
    }

    [Fact]
    public void Local_rule_cannot_allow_itself_outside_vpn()
    {
        var local = new LocalLayer { Rules = [Local("내 NAS", "192.168.50.0/24") with { AllowOutsideVpn = true }] };

        var result = LayerMerger.Merge(Configs.Example(), AllowLocal, local);

        Assert.False(Assert.Single(result.Config.Rules, r => r.Name == "내 NAS").AllowOutsideVpn);
        Assert.Contains(result.Warnings, w => w.Subject == "내 NAS");
    }

    [Fact]
    public void Local_adapter_binding_pins_a_policy_network_to_this_pc_adapter()
    {
        var local = new LocalLayer { AdapterBindings = [new AdapterBinding("equip", "00-E0-4C-99-99-99")] };

        var result = LayerMerger.Merge(Configs.Example(), AllowLocal, local);

        Assert.Equal("00-E0-4C-99-99-99", Assert.Single(result.Config.Networks, n => n.Id == "equip").Match.AdapterMac);
    }
}
