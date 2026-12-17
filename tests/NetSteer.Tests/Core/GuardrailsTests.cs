using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class GuardrailsTests
{
    private static readonly HostSnapshot Host = Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.Vpn()) with
    {
        Vpn = new VpnState { Connected = true, ServerAddresses = [IPAddress.Parse("198.51.100.9")] },
    };

    private static IReadOnlyList<Issue> Check(DesiredState desired, ProtectedList? list = null) =>
        Guardrails.Check(desired, Host, list ?? ProtectedList.Defaults);

    [Fact]
    public void Catch_all_nrpt_is_refused()
    {
        var desired = new DesiredState { Nrpt = [new NrptItem(".", [IPAddress.Parse("10.20.0.10")], "전부")] };

        Assert.Contains(Check(desired), i => i.Code == IssueCode.CatchAllNrpt);
    }

    [Theory]
    [InlineData("update.microsoft.com")]
    [InlineData("microsoft.com")]          // 보호 도메인을 덮는 상위 도메인
    [InlineData(".windowsupdate.com")]
    public void Nrpt_over_protected_domain_is_refused(string ns)
    {
        var desired = new DesiredState { Nrpt = [new NrptItem(ns, [IPAddress.Parse("10.20.0.10")], "x")] };

        Assert.Contains(Check(desired), i => i.Code == IssueCode.ProtectedTarget);
    }

    [Fact]
    public void Unrelated_nrpt_is_allowed()
    {
        var desired = new DesiredState { Nrpt = [new NrptItem("corp.local", [IPAddress.Parse("10.20.0.10")], "x")] };

        Assert.Empty(Check(desired));
    }

    [Theory]
    [InlineData(@"%ProgramFiles%\Windows Defender\MsMpEng.exe")]
    [InlineData(@"%PROGRAMDATA%\Microsoft\Windows Defender\Platform\4.18.2\MsMpEng.exe")]
    [InlineData(@"C:\Program Files\Contoso VPN\vpnagent.exe")]
    public void Blocking_protected_app_is_refused(string app)
    {
        var list = ProtectedList.Defaults.Add(new ProtectedList { Apps = [@"C:\Program Files\Contoso VPN\*.exe"] });
        var desired = new DesiredState { Firewall = [new FirewallItem("NetSteer:x", app, Ids.WifiGuid, [], "x")] };

        Assert.Contains(Check(desired, list), i => i.Code == IssueCode.ProtectedTarget);
    }

    [Fact]
    public void Blocking_vpn_server_or_protected_range_is_refused()
    {
        var list = ProtectedList.Defaults with { Prefixes = [IpPrefix.Parse("203.0.113.0/24")] };
        var desired = new DesiredState
        {
            Firewall =
            [
                new FirewallItem("NetSteer:a", null, null, [IpPrefix.Parse("198.51.100.0/24")], "a"),
                new FirewallItem("NetSteer:b", null, null, [IpPrefix.Parse("203.0.113.128/25")], "b"),
            ],
        };

        var issues = Check(desired, list);

        Assert.Contains(issues, i => i.Code == IssueCode.ProtectedTarget && i.Subject == "a");
        Assert.Contains(issues, i => i.Code == IssueCode.ProtectedTarget && i.Subject == "b");
    }

    [Fact]
    public void Touching_vpn_adapter_is_refused()
    {
        var desired = new DesiredState
        {
            Metrics = [new MetricItem(Ids.VpnGuid, AddressFamily.InterNetwork, 5)],
            Routes = [new RouteItem(IpPrefix.Parse("10.0.0.0/8"), Ids.VpnGuid, null, 10, "r")],
        };

        Assert.Equal(2, Check(desired).Count(i => i.Code == IssueCode.VpnAdapterChange));
    }

    [Fact]
    public void Default_prefix_in_routes_or_blocks_is_refused()
    {
        var desired = new DesiredState
        {
            Routes = [new RouteItem(IpPrefix.DefaultIPv4, Ids.WifiGuid, IPAddress.Parse("192.168.0.1"), 10, "r")],
            Firewall = [new FirewallItem("NetSteer:f", null, null, [IpPrefix.DefaultIPv6], "f")],
        };

        Assert.Equal(2, Check(desired).Count(i => i.Code == IssueCode.NoDefaultRoute));
    }

    [Fact]
    public void Planner_reports_guardrail_violations_as_refusals()
    {
        var example = Configs.Example();
        var config = example with { Rules = [example.Rules[0] with { Targets = ["domain:."] }] };

        var plan = Planner.Compute(config, Hosts.Of(ExampleHosts.HomeWifi(), ExampleHosts.CorpOnDomain()), ProtectedList.Defaults);

        Assert.False(plan.CanApply);
        Assert.Contains(plan.Refusals, i => i.Code == IssueCode.CatchAllNrpt);
    }
}
