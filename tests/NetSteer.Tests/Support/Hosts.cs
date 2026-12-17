using System.Net;
using NetSteer.Core.Host;

namespace NetSteer.Tests.Support;

/// <summary>테스트용 어댑터와 PC 상태를 짧게 만든다.</summary>
internal static class Hosts
{
    public static AdapterState Wired(string id, string address, string gateway, NlaCategory category = NlaCategory.Private,
        string? gatewayMac = null, string mac = "00-11-22-33-44-01", string description = "Intel I219-V", int metric = 25) => new()
    {
        Id = Guid.Parse(id),
        Luid = 1,
        Description = description,
        Mac = mac,
        Kind = AdapterKind.Ethernet,
        IsUp = true,
        Addresses = [AdapterAddress.Parse(address)],
        Gateways = [IPAddress.Parse(gateway)],
        GatewayMac = gatewayMac,
        Category = category,
        Ipv4Metric = metric,
        Ipv6Metric = metric,
        AutomaticMetric = true,
    };

    public static AdapterState Wifi(string id, string ssid, string address, string gateway, string? ipv6 = null, string? gateway6 = null) => new()
    {
        Id = Guid.Parse(id),
        Luid = 2,
        Description = "Intel Wi-Fi 6E AX211",
        Mac = "00-11-22-33-44-02",
        Kind = AdapterKind.Wifi,
        IsUp = true,
        Addresses = ipv6 is null ? [AdapterAddress.Parse(address)] : [AdapterAddress.Parse(address), AdapterAddress.Parse(ipv6)],
        Gateways = gateway6 is null ? [IPAddress.Parse(gateway)] : [IPAddress.Parse(gateway), IPAddress.Parse(gateway6)],
        Ssid = ssid,
        Category = NlaCategory.Private,
        Ipv4Metric = 35,
        Ipv6Metric = 35,
        AutomaticMetric = true,
    };

    public static HostSnapshot Of(params AdapterState[] adapters) => new() { Adapters = adapters };
}

internal static class ExampleHosts
{
    /// <summary>설계 예시의 장비망 USB 랜(MAC 00-E0-4C-68-12-34).</summary>
    public static AdapterState Equip() =>
        Hosts.Wired(Ids.Equip, "192.168.10.5/24", "192.168.10.1", mac: "00-E0-4C-68-12-34", description: "Realtek USB GbE") with { Luid = 3 };

    public static AdapterState CorpOnDomain() =>
        Hosts.Wired(Ids.Wired, "10.20.3.4/16", "10.20.0.1", NlaCategory.DomainAuthenticated, gatewayMac: null)
            with { Addresses = [AdapterAddress.Parse("10.20.3.4/16"), AdapterAddress.Parse("fd12:3456::34/64")], Gateways = [IPAddress.Parse("10.20.0.1"), IPAddress.Parse("fd12:3456::1")], DnsServers = [IPAddress.Parse("10.20.0.10")] };

    public static AdapterState CorpLookalike() => CorpOnDomain() with { Category = NlaCategory.Public };

    public static AdapterState HomeWifi() =>
        Hosts.Wifi(Ids.Wifi, "HOME-5G", "192.168.0.20/24", "192.168.0.1", "2001:db8:1::20/64", "fe80::1");

    public static AdapterState Vpn() => new()
    {
        Id = Ids.VpnGuid,
        Luid = 5,
        Description = "Contoso VPN Adapter",
        Kind = AdapterKind.Vpn,
        IsUp = true,
        Addresses = [AdapterAddress.Parse("10.99.0.7/32")],
        Category = NlaCategory.DomainAuthenticated,
        Ipv4Metric = 1,
        AutomaticMetric = false,
    };

    public static AdapterState Tether() =>
        Hosts.Wired(Ids.Tether, "172.20.10.2/28", "172.20.10.1", NlaCategory.Public, mac: "02-11-22-33-44-55", description: "Remote NDIS based Internet Sharing Device")
            with { Luid = 4, Kind = AdapterKind.Mobile };
}
