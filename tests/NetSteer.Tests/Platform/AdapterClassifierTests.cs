using System.Net.NetworkInformation;
using NetSteer.Core.Host;
using NetSteer.Platform;

namespace NetSteer.Tests.Platform;

public class AdapterClassifierTests
{
    [Theory]
    [InlineData(NetworkInterfaceType.Ethernet, "Intel(R) Ethernet Connection I219-LM", AdapterKind.Ethernet)]
    [InlineData(NetworkInterfaceType.Wireless80211, "Intel(R) Wi-Fi 6 AX201", AdapterKind.Wifi)]
    [InlineData(NetworkInterfaceType.Wwanpp, "Generic Mobile Broadband Adapter", AdapterKind.Mobile)]
    [InlineData(NetworkInterfaceType.Ppp, "WAN Miniport (IKEv2)", AdapterKind.Vpn)]
    [InlineData(NetworkInterfaceType.Ethernet, "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", AdapterKind.Vpn)]
    [InlineData(NetworkInterfaceType.Unknown, "WireGuard Tunnel", AdapterKind.Vpn)]
    [InlineData(NetworkInterfaceType.Ethernet, "Hyper-V Virtual Ethernet Adapter", AdapterKind.Ethernet)]
    [InlineData(NetworkInterfaceType.Unknown, "Something", AdapterKind.Other)]
    [InlineData(NetworkInterfaceType.Tunnel, "Teredo Tunneling Pseudo-Interface", AdapterKind.Other)]
    [InlineData(NetworkInterfaceType.Tunnel, "Microsoft ISATAP Adapter", AdapterKind.Other)]
    [InlineData(NetworkInterfaceType.Tunnel, "Microsoft 6to4 Adapter", AdapterKind.Other)]
    public void Classifies_adapter_kind(NetworkInterfaceType type, string description, AdapterKind expected) =>
        Assert.Equal(expected, AdapterClassifier.KindOf(type, description));
}
