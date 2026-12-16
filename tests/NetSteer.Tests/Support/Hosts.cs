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
