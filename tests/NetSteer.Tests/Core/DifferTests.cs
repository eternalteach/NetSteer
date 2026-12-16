using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Addressing;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class DifferTests
{
    private static RouteItem Route(string prefix, string rule = "r") =>
        new(IpPrefix.Parse(prefix), Ids.WiredGuid, IPAddress.Parse("10.20.0.1"), 10, rule);

    [Fact]
    public void Nothing_to_do_when_current_matches_desired()
    {
        var state = new DesiredState
        {
            Metrics = [new MetricItem(Ids.WifiGuid, AddressFamily.InterNetwork, 5)],
            Routes = [Route("10.0.0.0/8")],
            Nrpt = [new NrptItem("corp.local", [IPAddress.Parse("10.20.0.10")], "r")],
        };

        Assert.True(Differ.Diff(state, state).IsEmpty);
    }

    [Fact]
    public void Changes_come_in_least_disruptive_order()
    {
        var current = new DesiredState
        {
            Metrics = [new MetricItem(Ids.WifiGuid, AddressFamily.InterNetwork, 100)],
            Routes = [Route("172.16.0.0/12", "old")],
            Nrpt = [new NrptItem("old.local", [IPAddress.Parse("10.20.0.10")], "old")],
            Firewall = [new FirewallItem("NetSteer:old", null, null, [IpPrefix.Parse("172.16.0.0/12")], "old")],
        };
        var desired = new DesiredState
        {
            Metrics = [new MetricItem(Ids.WifiGuid, AddressFamily.InterNetwork, 5)],
            Routes = [Route("10.0.0.0/8")],
            Nrpt = [new NrptItem("corp.local", [IPAddress.Parse("10.20.0.10")], "r")],
            Firewall = [new FirewallItem("NetSteer:r", "C:\\a.exe", Ids.WifiGuid, [], "r")],
        };

        var kinds = Differ.Diff(desired, current).Changes.Select(c => (c.Kind, c.Item.GetType().Name)).ToList();

        Assert.Equal(
        [
            (ChangeKind.Add, nameof(RouteItem)),
            (ChangeKind.Set, nameof(MetricItem)),
            (ChangeKind.Remove, nameof(RouteItem)),
            (ChangeKind.Add, nameof(NrptItem)),
            (ChangeKind.Remove, nameof(NrptItem)),
            (ChangeKind.Add, nameof(FirewallItem)),
            (ChangeKind.Remove, nameof(FirewallItem)),
        ], kinds);
    }

    [Fact]
    public void Metric_no_longer_wanted_is_restored_to_automatic()
    {
        var current = new DesiredState { Metrics = [new MetricItem(Ids.TetherGuid, AddressFamily.InterNetwork, 120)] };

        var change = Assert.Single(Differ.Diff(DesiredState.Empty, current).Changes);

        Assert.Equal(ChangeKind.RestoreAutomatic, change.Kind);
    }

    [Fact]
    public void Changed_nrpt_servers_or_firewall_scope_become_updates()
    {
        var current = new DesiredState
        {
            Nrpt = [new NrptItem("corp.local", [IPAddress.Parse("10.20.0.10")], "r")],
            Firewall = [new FirewallItem("NetSteer:r", null, null, [IpPrefix.Parse("10.0.0.0/8")], "r")],
        };
        var desired = new DesiredState
        {
            Nrpt = [new NrptItem("corp.local", [IPAddress.Parse("10.20.0.11")], "r")],
            Firewall = [new FirewallItem("NetSteer:r", null, null, [IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("fd12::/16")], "r")],
        };

        var changes = Differ.Diff(desired, current).Changes;

        Assert.Equal(2, changes.Count);
        Assert.All(changes, c => Assert.Equal(ChangeKind.Update, c.Kind));
    }
}
