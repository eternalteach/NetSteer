using NetSteer.Contracts.Signing;
using NetSteer.Core;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public class ServiceSettingsTests
{
    private static readonly ManagementSettings Managed = new() { Mode = ManagementMode.Managed, Group = "team-a", PolicyUrl = @"\\fs\team-a.policy.json" };

    private static PolicyDocument Policy(PolicyLocks? locks = null, ProtectedAdditions? extra = null) => new()
    {
        Group = "team-a",
        Version = 4,
        Settings = EngineFixture.LabConfig(),
        Locks = locks ?? new PolicyLocks(),
        Protected = extra ?? new ProtectedAdditions(),
    };

    [Fact]
    public void Standalone_uses_the_pc_config_and_allows_pause()
    {
        var pc = EngineFixture.LabConfig();

        var effective = ServiceSettings.Compute(pc, new LocalLayer(), ProtectedList.Defaults, policy: null);

        Assert.Same(pc, effective.Config);
        Assert.True(effective.PauseAllowed);
        Assert.Empty(effective.Warnings);
    }

    [Fact]
    public void Managed_without_a_policy_applies_nothing_and_warns()
    {
        var pc = new NetSteerConfig { Management = Managed };

        var effective = ServiceSettings.Compute(pc, new LocalLayer(), ProtectedList.Defaults, policy: null);

        Assert.Empty(effective.Config.Rules);
        Assert.Empty(effective.Config.Networks);
        Assert.Contains(effective.Warnings, w => w.Code == IssueCode.PolicyNotReceived);
    }

    [Fact]
    public void Managed_policy_merges_local_layer_and_keeps_pc_management()
    {
        var pc = new NetSteerConfig { Management = Managed };
        var local = new LocalLayer
        {
            Rules = [new Rule { Name = "내 장비", Type = RuleType.Destination, Targets = ["10.40.0.0/16"], Action = RuleAction.Route, Use = "home" }],
        };

        var effective = ServiceSettings.Compute(pc, local, ProtectedList.Defaults, Policy(new PolicyLocks { AllowLocalRules = true }));

        Assert.Equal(["실험실", "내 장비"], effective.Config.Rules.Select(r => r.Name));
        Assert.Equal(Managed, effective.Config.Management);
        Assert.Contains("실험실", effective.LockedRules);
        Assert.False(effective.PauseAllowed);
    }

    [Fact]
    public void Policy_can_only_add_to_the_protected_list_and_bad_prefixes_warn()
    {
        var pc = new NetSteerConfig { Management = Managed };
        var extra = new ProtectedAdditions { Apps = [@"C:\Sec\agent.exe"], Prefixes = ["203.0.113.0/24", "nope"] };

        var effective = ServiceSettings.Compute(pc, new LocalLayer(), ProtectedList.Defaults, Policy(extra: extra));

        Assert.Contains(@"C:\Sec\agent.exe", effective.Protected.Apps);
        Assert.All(ProtectedList.Defaults.Apps, a => Assert.Contains(a, effective.Protected.Apps));
        Assert.Equal([IpPrefix.Parse("203.0.113.0/24")], effective.Protected.Prefixes);
        Assert.Contains(effective.Warnings, w => w.Code == IssueCode.InvalidValue && w.Message.Contains("nope", StringComparison.Ordinal));
    }
}
