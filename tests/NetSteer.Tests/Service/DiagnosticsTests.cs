using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public class DiagnosticsTests
{
    [Fact]
    public void Locked_firewall_and_group_policy_nrpt_show_up_as_failed_checks()
    {
        var platform = new FakePlatform { FirewallLocalRules = false, GroupPolicyNrpt = true };
        platform.Host = Hosts.Of(Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1"));

        var results = new Diagnostics(platform.Services()).Run();

        Assert.Contains(results, r => r.Check == Diagnostics.FirewallLocalRules && !r.Passed);
        Assert.Contains(results, r => r.Check == Diagnostics.LocalNrpt && !r.Passed);
    }

    [Fact]
    public void Healthy_pc_passes_every_check()
    {
        var platform = new FakePlatform();
        platform.Host = Hosts.Of(Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1"));
        platform.RouteTable.Add(new(NetSteer.Core.Addressing.IpPrefix.DefaultIPv4, Ids.WiredGuid, System.Net.IPAddress.Parse("192.168.0.1"), 0, ""));

        var results = new Diagnostics(platform.Services()).Run();

        Assert.All(results, r => Assert.True(r.Passed, r.Check));
    }
}
