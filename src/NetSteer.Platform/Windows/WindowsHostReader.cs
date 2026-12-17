using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Management.Infrastructure;
using NetSteer.Core.Addressing;
using NetSteer.Core.Host;

namespace NetSteer.Platform.Windows;

/// <summary>
/// 지금 PC 상태를 읽는다: 어댑터(NetworkInterface), 메트릭(IP Helper), NLA 분류(WMI 연결 프로필),
/// SSID(wlanapi), 게이트웨이 MAC(이웃 표), VPN 상태, 방화벽 로컬 규칙 병합 여부.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsHostReader(IMetricStore metrics, IRouteStore routes, IFirewallStore firewall) : IHostReader
{
    public HostSnapshot ReadHost()
    {
        var categories = NlaCategories();
        var ssids = Ssids();
        var adapters = new List<AdapterState>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback || !Guid.TryParse(nic.Id, out var id))
            {
                continue;
            }

            adapters.Add(Read(nic, id, categories, ssids));
        }

        return new HostSnapshot
        {
            Adapters = adapters,
            Vpn = ReadVpn(adapters),
            FirewallLocalRulesApply = firewall.LocalRulesApply(),
            DriverAvailable = false, // 앱별 출구 지정 드라이버는 이후 단계에서 붙인다.
        };
    }

    private AdapterState Read(NetworkInterface nic, Guid id, IReadOnlyDictionary<uint, NlaCategory> categories, IReadOnlyDictionary<Guid, string> ssids)
    {
        var props = nic.GetIPProperties();
        var gateways = props.GatewayAddresses.Select(g => g.Address).Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)).ToList();
        var luid = Native.ConvertInterfaceGuidToLuid(id, out var l) == 0 ? l : 0UL;
        var v4 = TryMetric(id, AddressFamily.InterNetwork);
        var v6 = TryMetric(id, AddressFamily.InterNetworkV6);
        var mac = nic.GetPhysicalAddress().GetAddressBytes();
        return new AdapterState
        {
            Id = id,
            Luid = luid,
            Description = nic.Description,
            Mac = mac.Length == 0 ? "" : Convert.ToHexString(mac),
            Kind = AdapterClassifier.KindOf(nic.NetworkInterfaceType, nic.Description),
            IsUp = nic.OperationalStatus == OperationalStatus.Up,
            Addresses = props.UnicastAddresses.Select(u => new AdapterAddress(u.Address, u.PrefixLength)).ToList(),
            Gateways = gateways,
            GatewayMac = luid == 0 ? null : GatewayMac(luid, gateways.FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork)),
            DnsServers = props.DnsAddresses.ToList(),
            DnsSuffix = string.IsNullOrEmpty(props.DnsSuffix) ? null : props.DnsSuffix,
            Ssid = ssids.GetValueOrDefault(id),
            Category = luid != 0 && Native.ConvertInterfaceLuidToIndex(luid, out var index) == 0 ? categories.GetValueOrDefault(index, NlaCategory.Public) : NlaCategory.Public,
            Ipv4Metric = v4?.Metric ?? 0,
            Ipv6Metric = v6?.Metric ?? 0,
            AutomaticMetric = (v4?.Automatic ?? true) && (v6?.Automatic ?? true),
        };
    }

    private InterfaceMetric? TryMetric(Guid id, AddressFamily family)
    {
        try
        {
            return metrics.Read(id, family);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null; // 그 주소 체계가 어댑터에 묶여 있지 않음.
        }
    }

    private VpnState ReadVpn(IReadOnlyList<AdapterState> adapters)
    {
        var vpn = adapters.Where(a => a.Kind == AdapterKind.Vpn && a.IsUp).Select(a => a.Id).ToHashSet();
        if (vpn.Count == 0)
        {
            return VpnState.None;
        }

        var halves = new[] { IpPrefix.Parse("0.0.0.0/1"), IpPrefix.Parse("128.0.0.0/1") };
        var vpnRoutes = routes.List().Where(r => vpn.Contains(r.AdapterId)).Select(r => r.Destination).ToHashSet();
        var full = vpnRoutes.Contains(IpPrefix.DefaultIPv4) || halves.All(vpnRoutes.Contains);
        return new VpnState { Connected = true, FullTunnel = full };
    }

    private static string? GatewayMac(ulong luid, IPAddress? gateway)
    {
        if (gateway is null)
        {
            return null;
        }

        var row = new MibIpNetRow2 { Address = SockAddrInet.From(gateway, AddressFamily.InterNetwork), InterfaceLuid = luid };
        if (Native.GetIpNetEntry2(ref row) != 0 && Native.ResolveIpNetEntry2(ref row, IntPtr.Zero) != 0)
        {
            return null;
        }

        var length = (int)Math.Min(row.PhysicalAddressLength, 32);
        return length == 0 ? null : Convert.ToHexString(((ReadOnlySpan<byte>)row.PhysicalAddress)[..length]);
    }

    /// <summary>NLA 분류(Get-NetConnectionProfile과 같은 WMI MSFT_NetConnectionProfile), 인터페이스 번호별.</summary>
    private static Dictionary<uint, NlaCategory> NlaCategories()
    {
        var result = new Dictionary<uint, NlaCategory>();
        using var session = CimSession.Create(null);
        foreach (var profile in session.EnumerateInstances(@"root\StandardCimv2", "MSFT_NetConnectionProfile"))
        {
            using (profile)
            {
                if (profile.CimInstanceProperties["InterfaceIndex"]?.Value is uint index)
                {
                    result[index] = Convert.ToUInt32(profile.CimInstanceProperties["NetworkCategory"]?.Value ?? 0u, System.Globalization.CultureInfo.InvariantCulture) switch
                    {
                        1 => NlaCategory.Private,
                        2 => NlaCategory.DomainAuthenticated,
                        _ => NlaCategory.Public,
                    };
                }
            }
        }

        return result;
    }

    private static Dictionary<Guid, string> Ssids()
    {
        var result = new Dictionary<Guid, string>();
        if (WlanNative.WlanOpenHandle(2, IntPtr.Zero, out _, out var handle) != 0)
        {
            return result; // 무선 서비스(WLAN AutoConfig)가 없는 PC.
        }

        try
        {
            Native.Check(WlanNative.WlanEnumInterfaces(handle, IntPtr.Zero, out var list), "무선 어댑터 목록");
            try
            {
                var count = Marshal.ReadInt32(list);
                var size = Marshal.SizeOf<WlanNative.InterfaceInfo>();
                for (var i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WlanNative.InterfaceInfo>(list + 8 + (i * size));
                    if (WlanNative.WlanQueryInterface(handle, info.InterfaceGuid, WlanNative.CurrentConnection, IntPtr.Zero, out _, out var data, IntPtr.Zero) != 0)
                    {
                        continue; // 연결되지 않은 무선 어댑터.
                    }

                    try
                    {
                        var length = Math.Min(Marshal.ReadInt32(data, WlanNative.SsidLengthOffset), 32);
                        var bytes = new byte[length];
                        Marshal.Copy(data + WlanNative.SsidLengthOffset + 4, bytes, 0, length);
                        result[info.InterfaceGuid] = Encoding.UTF8.GetString(bytes);
                    }
                    finally
                    {
                        WlanNative.WlanFreeMemory(data);
                    }
                }
            }
            finally
            {
                WlanNative.WlanFreeMemory(list);
            }
        }
        finally
        {
            _ = WlanNative.WlanCloseHandle(handle, IntPtr.Zero);
        }

        return result;
    }
}
