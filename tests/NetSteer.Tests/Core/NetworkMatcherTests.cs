using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Core;

public class NetworkMatcherTests
{
    private const string WiredId = "aaaaaaaa-0000-0000-0000-000000000001";
    private const string WifiId = "aaaaaaaa-0000-0000-0000-000000000002";

    private static NetworkProfile Corp(MatchTrust trust, string? gatewayMac = null) => new()
    {
        Id = "corp",
        Name = "사내망",
        Kind = NetworkKind.Wired,
        Match = new NetworkMatch
        {
            IpRange = [IpPrefix.Parse("10.20.0.0/16")],
            Gateway = IPAddress.Parse("10.20.0.1"),
            GatewayMac = gatewayMac,
            Trust = trust,
        },
    };

    private static NetworkProfile HomeWifi() => new()
    {
        Id = "wifi",
        Name = "Wi-Fi",
        Kind = NetworkKind.Wifi,
        Match = new NetworkMatch { Ssid = "HOME-5G" },
    };

    [Fact]
    public void Wifi_matches_by_ssid_and_is_weak()
    {
        var config = new NetSteerConfig { Networks = [HomeWifi()] };
        var host = Hosts.Of(Hosts.Wifi(WifiId, "HOME-5G", "192.168.0.20/24", "192.168.0.1"));

        var match = Assert.Single(NetworkMatcher.Match(config, host));

        Assert.Equal("wifi", match.NetworkId);
        Assert.False(match.Strong);
    }

    [Fact]
    public void Unset_conditions_are_not_checked_and_set_ones_must_all_match()
    {
        var config = new NetSteerConfig { Networks = [HomeWifi()] };
        var host = Hosts.Of(Hosts.Wifi(WifiId, "CAFE", "192.168.0.20/24", "192.168.0.1"));

        Assert.Null(Assert.Single(NetworkMatcher.Match(config, host)).NetworkId);
    }

    [Fact]
    public void Domain_authenticated_trust_needs_nla_domain_category()
    {
        var config = new NetSteerConfig { Networks = [Corp(MatchTrust.DomainAuthenticated)] };

        var onDomain = NetworkMatcher.Match(config, Hosts.Of(Hosts.Wired(WiredId, "10.20.3.4/16", "10.20.0.1", NlaCategory.DomainAuthenticated)));
        var lookalike = NetworkMatcher.Match(config, Hosts.Of(Hosts.Wired(WiredId, "10.20.3.4/16", "10.20.0.1", NlaCategory.Public)));

        Assert.True(Assert.Single(onDomain).Strong);
        Assert.Equal("corp", Assert.Single(lookalike).NetworkId);
        Assert.False(Assert.Single(lookalike).Strong);
    }

    [Fact]
    public void Gateway_mac_trust_needs_matching_gateway_mac()
    {
        var config = new NetSteerConfig { Networks = [Corp(MatchTrust.GatewayMac, "00:AA:BB:CC:DD:EE")] };

        var real = NetworkMatcher.Match(config, Hosts.Of(Hosts.Wired(WiredId, "10.20.3.4/16", "10.20.0.1", gatewayMac: "00-aa-bb-cc-dd-ee")));
        var fake = NetworkMatcher.Match(config, Hosts.Of(Hosts.Wired(WiredId, "10.20.3.4/16", "10.20.0.1", gatewayMac: "00-aa-bb-cc-dd-ff")));

        Assert.True(Assert.Single(real).Strong);
        Assert.Null(Assert.Single(fake).NetworkId);   // GatewayMac 조건 자체가 틀림
    }

    [Fact]
    public void Adapter_description_pattern_is_case_insensitive_wildcard()
    {
        var config = new NetSteerConfig
        {
            Networks = [new NetworkProfile { Id = "tether", Name = "테더링", Kind = NetworkKind.Tethering, Match = new NetworkMatch { AdapterDescription = "remote ndis*" } }],
        };
        var host = Hosts.Of(Hosts.Wired(WiredId, "172.20.10.2/28", "172.20.10.1", description: "Remote NDIS based Internet Sharing Device"));

        Assert.Equal("tether", Assert.Single(NetworkMatcher.Match(config, host)).NetworkId);
    }

    [Fact]
    public void Wired_adapter_pinned_by_mac_counts_as_strong()
    {
        var config = new NetSteerConfig
        {
            Networks = [new NetworkProfile { Id = "equip", Name = "장비망", Kind = NetworkKind.Equipment, Match = new NetworkMatch { AdapterMac = "00:E0:4C:68:12:34" } }],
        };
        var host = Hosts.Of(Hosts.Wired(WiredId, "192.168.10.5/24", "192.168.10.1", mac: "00-E0-4C-68-12-34"));

        Assert.True(Assert.Single(NetworkMatcher.Match(config, host)).Strong);
    }

    [Fact]
    public void Disconnected_adapters_are_ignored()
    {
        var config = new NetSteerConfig { Networks = [HomeWifi()] };
        var host = Hosts.Of(Hosts.Wifi(WifiId, "HOME-5G", "192.168.0.20/24", "192.168.0.1") with { IsUp = false });

        Assert.Empty(NetworkMatcher.Match(config, host));
    }
}
