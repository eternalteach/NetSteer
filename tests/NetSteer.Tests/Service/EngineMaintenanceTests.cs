using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class EngineMaintenanceTests : IDisposable
{
    private readonly EngineFixture _f = new();

    public void Dispose() => _f.Dispose();

    private static Task<CycleResult> Cycle(Engine e) => e.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

    [Fact]
    public async Task Route_removed_by_someone_else_is_put_back_twice_then_the_rule_stops()
    {
        using var engine = _f.CreateEngine();
        await Cycle(engine);

        for (var i = 1; i <= 2; i++)
        {
            _f.Platform.RouteTable.Clear();
            var again = await Cycle(engine);
            Assert.Single(_f.Platform.RouteTable);
            Assert.DoesNotContain(again.Warnings, w => w.Code == IssueCode.RouteFight);
        }

        _f.Platform.RouteTable.Clear();
        var third = await Cycle(engine);

        Assert.Empty(_f.Platform.RouteTable);
        Assert.Contains(third.Warnings, w => w.Code == IssueCode.RouteFight && w.Subject == "실험실");
    }

    [Fact]
    public async Task Route_that_survives_a_cycle_resets_the_removal_count()
    {
        using var engine = _f.CreateEngine();
        await Cycle(engine);
        _f.Platform.RouteTable.Clear();
        await Cycle(engine);
        _f.Platform.RouteTable.Clear();
        await Cycle(engine);
        await Cycle(engine); // 남아 있었다: 횟수가 0으로

        _f.Platform.RouteTable.Clear();
        var result = await Cycle(engine);

        Assert.Single(_f.Platform.RouteTable);
        Assert.DoesNotContain(result.Warnings, w => w.Code == IssueCode.RouteFight);
    }

    [Fact]
    public async Task Reset_removes_only_what_netsteer_made_and_leaves_vpn_alone()
    {
        var vpnRoute = new RouteItem(IpPrefix.Parse("10.30.0.0/16"), Ids.VpnGuid, null, 1, "");
        _f.Platform.Host = _f.Platform.Host with { Adapters = [.. _f.Platform.Host.Adapters, Vpn()] };
        _f.Platform.RouteTable.Add(vpnRoute);
        _f.Platform.MetricTable[(Ids.VpnGuid, AddressFamily.InterNetwork)] = new(1, false);
        _f.Platform.FirewallTable["Contoso VPN"] = new FirewallItem("Contoso VPN", null, null, [], "");
        using var engine = _f.CreateEngine();
        await Cycle(engine);
        _f.Platform.NrptTable["corp.example"] = new NrptItem("corp.example", [IPAddress.Parse("10.0.0.53")], "사내");
        _f.Platform.FirewallTable.Remove("Contoso VPN");
        _f.Platform.FirewallTable["NetSteer:막음"] = new FirewallItem("NetSteer:막음", null, null, [], "막음");

        await engine.ResetToDefaultsAsync(CancellationToken.None);

        Assert.Equal([vpnRoute], _f.Platform.RouteTable);
        Assert.Empty(_f.Platform.NrptTable);
        Assert.Empty(_f.Platform.FirewallTable);
        Assert.True(_f.Platform.Read(Ids.WifiGuid, AddressFamily.InterNetwork).Automatic);
        Assert.True(_f.Platform.Read(Ids.WiredGuid, AddressFamily.InterNetwork).Automatic);
        Assert.Equal(new NetSteer.Platform.InterfaceMetric(1, false), _f.Platform.Read(Ids.VpnGuid, AddressFamily.InterNetwork));
        Assert.Contains($"dhcp {Ids.Wired}", _f.Platform.Writes);
        Assert.DoesNotContain($"dhcp {Ids.Vpn}", _f.Platform.Writes);
    }

    [Fact]
    public async Task Paused_engine_ignores_cycles_until_resumed()
    {
        using var engine = _f.CreateEngine();
        await Cycle(engine);
        await engine.PauseAsync(CancellationToken.None);
        Assert.Empty(_f.Platform.RouteTable);

        Assert.Equal(CycleOutcome.Paused, (await Cycle(engine)).Outcome);
        Assert.Empty(_f.Platform.RouteTable);

        var resumed = await engine.ResumeAsync(CancellationToken.None);
        Assert.Equal(CycleOutcome.Committed, resumed.Outcome);
        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Automatic_cycle_skips_a_route_change_that_would_move_a_live_remote_session()
    {
        _f.Platform.RemotePeers.Add(IPAddress.Parse("10.30.1.2"));
        using var engine = _f.CreateEngine();

        var auto = await Cycle(engine);

        Assert.Empty(_f.Platform.RouteTable);
        Assert.Contains($"metric {Ids.Wifi} InterNetwork 5", _f.Platform.Writes);
        Assert.Contains(auto.Warnings, w => w.Code == IssueCode.RemoteSessionProtected && w.Subject == "실험실");

        var user = await engine.RunCycleAsync(CycleTrigger.User, CancellationToken.None);
        Assert.Equal(CycleOutcome.AwaitingConfirm, user.Outcome);
        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Domain_rule_resolves_names_into_host_routes_and_keeps_nrpt_when_resolving_fails()
    {
        _f.Config = DomainConfig();
        _f.Platform.Dns["git.corp.example"] = [IPAddress.Parse("10.30.4.4")];
        using var engine = _f.CreateEngine();

        await Cycle(engine);
        Assert.Contains(_f.Platform.RouteTable, r => r.Destination == IpPrefix.Parse("10.30.4.4/32"));
        Assert.True(_f.Platform.NrptTable.ContainsKey("git.corp.example"));

        _f.Platform.Dns.Clear();
        var failed = await Cycle(engine);
        Assert.DoesNotContain(_f.Platform.RouteTable, r => r.Destination == IpPrefix.Parse("10.30.4.4/32"));
        Assert.True(_f.Platform.NrptTable.ContainsKey("git.corp.example"));
        Assert.Contains(failed.Warnings, w => w.Code == IssueCode.ResolveFailed);
    }

    [Fact]
    public async Task Group_policy_nrpt_makes_domain_rules_impossible_without_writing_local_nrpt()
    {
        _f.Config = DomainConfig();
        _f.Platform.Dns["git.corp.example"] = [IPAddress.Parse("10.30.4.4")];
        _f.Platform.GroupPolicyNrpt = true;
        using var engine = _f.CreateEngine();

        var result = await Cycle(engine);

        Assert.Empty(_f.Platform.NrptTable);
        Assert.Contains(result.Warnings, w => w.Code == IssueCode.NrptLocked);
        Assert.Contains(result.Plan!.Rules, r => r.Rule == "깃" && r.State == RuleState.NotPossibleByPolicy);
    }

    private NetSteerConfig DomainConfig() => _f.Config with
    {
        Networks = [_f.Config.Networks[0] with { Dns = [IPAddress.Parse("192.168.0.53")] }, _f.Config.Networks[1]],
        Rules =
        [
            new Rule
            {
                Name = "깃", Type = RuleType.Destination, Targets = ["domain:git.corp.example"], Action = RuleAction.Route, Use = "home",
                DomainRoutes = new DomainRouteSettings { Enabled = true, AllowedRanges = [IpPrefix.Parse("10.30.0.0/16")] },
            },
        ],
    };

    private static AdapterState Vpn() => new()
    {
        Id = Ids.VpnGuid,
        Luid = 5,
        Description = "Contoso VPN Adapter",
        Mac = "00-11-22-33-44-05",
        Kind = AdapterKind.Vpn,
        IsUp = true,
        Addresses = [AdapterAddress.Parse("10.99.0.7/32")],
        Category = NlaCategory.Private,
        Ipv4Metric = 1,
    };
}
