using System.Net.NetworkInformation;
using NetSteer.Core.Host;

namespace NetSteer.Platform;

/// <summary>
/// 어댑터 종류를 형식과 설명으로 정한다. Windows에 "이 어댑터는 VPN"이라는 공통 표식이 없어서
/// VPN은 PPP·터널 형식이나 잘 알려진 VPN 제품 이름으로 짐작한다.
/// </summary>
public static class AdapterClassifier
{
    private static readonly string[] VpnMarkers =
        ["VPN", "WireGuard", "TAP-Windows", "Wintun", "AnyConnect", "GlobalProtect", "Fortinet", "Pulse Secure", "Zscaler", "OpenVPN", "PANGP"];

    /// <summary>IPv6 전환용 터널. VPN이 아니다.</summary>
    private static readonly string[] TransitionTunnels = ["Teredo", "ISATAP", "6to4", "IP-HTTPS"];

    public static AdapterKind KindOf(NetworkInterfaceType type, string description)
    {
        ArgumentNullException.ThrowIfNull(description);
        if (TransitionTunnels.Any(m => description.Contains(m, StringComparison.OrdinalIgnoreCase)))
        {
            return AdapterKind.Other;
        }

        if (type is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel
            || VpnMarkers.Any(m => description.Contains(m, StringComparison.OrdinalIgnoreCase)))
        {
            return AdapterKind.Vpn;
        }

        return type switch
        {
            NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT
                or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.Ethernet3Megabit => AdapterKind.Ethernet,
            NetworkInterfaceType.Wireless80211 => AdapterKind.Wifi,
            NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2 => AdapterKind.Mobile,
            _ => AdapterKind.Other,
        };
    }
}
