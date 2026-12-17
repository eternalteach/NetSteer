using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace NetSteer.Platform.Windows;

/// <summary>경로 표 변경(NotifyRouteChange2)과 주소·연결 변경(NetworkChange)을 하나의 Changed로 알린다.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsChangeNotifier : IChangeNotifier, IDisposable
{
    private readonly Native.RouteChangeCallback _callback;
    private IntPtr _handle;

    public WindowsChangeNotifier()
    {
        _callback = (_, _, _) => Raise();
        Native.Check(Native.NotifyRouteChange2(Native.AfUnspec, _callback, IntPtr.Zero, false, out _handle), "경로 변경 알림 등록");
        NetworkChange.NetworkAddressChanged += OnChanged;
        NetworkChange.NetworkAvailabilityChanged += OnAvailability;
    }

    public event EventHandler? Changed;

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnAvailability;
        if (_handle != IntPtr.Zero)
        {
            _ = Native.CancelMibChangeNotify2(_handle);
            _handle = IntPtr.Zero;
        }

        GC.KeepAlive(_callback);
    }

    private void OnChanged(object? sender, EventArgs e) => Raise();

    private void OnAvailability(object? sender, NetworkAvailabilityEventArgs e) => Raise();

    /// <summary>
    /// 알림 콜백 스레드에서 바로 처리하지 않고 넘긴다. 처리 중에 Dispose(CancelMibChangeNotify2)가 불리면
    /// 진행 중인 콜백을 기다리다 서로 멈추기 때문이다.
    /// </summary>
    private void Raise() => ThreadPool.QueueUserWorkItem(_ => Changed?.Invoke(this, EventArgs.Empty));
}

/// <summary>IPv4 DHCP 주소 갱신(IpRenewAddress). DHCP를 쓰지 않는 어댑터는 건너뛴다.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDhcp : IDhcp
{
    public void Renew(Guid adapterId)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => Guid.TryParse(n.Id, out var id) && id == adapterId);
        if (nic is null || !nic.Supports(NetworkInterfaceComponent.IPv4) || !nic.GetIPProperties().GetIPv4Properties().IsDhcpEnabled)
        {
            return;
        }

        Native.Check(Native.ConvertInterfaceLuidToIndex(Native.LuidOf(adapterId), out var index), "어댑터 번호 찾기");
        uint size = 0;
        _ = DhcpNative.GetInterfaceInfo(IntPtr.Zero, ref size);
        var table = Marshal.AllocHGlobal((int)size);
        try
        {
            Native.Check(DhcpNative.GetInterfaceInfo(table, ref size), "어댑터 표 읽기");
            var count = Marshal.ReadInt32(table);
            for (var i = 0; i < count; i++)
            {
                var map = table + 4 + (i * DhcpNative.IndexMapSize);
                if ((uint)Marshal.ReadInt32(map) == index)
                {
                    Native.Check(DhcpNative.IpRenewAddress(map), $"DHCP 갱신 {adapterId}");
                    return;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(table);
        }
    }
}

/// <summary>Windows 구현을 묶는다.</summary>
[SupportedOSPlatform("windows")]
public static class WindowsPlatform
{
    public static PlatformServices Create()
    {
        var routes = new WindowsRouteStore();
        var metrics = new WindowsMetricStore();
        var firewall = new WindowsFirewallStore();
        return new PlatformServices(
            new WindowsHostReader(metrics, routes, firewall),
            routes,
            metrics,
            new WindowsNrptStore(),
            firewall,
            new Net.TcpProbe(),
            new Net.SystemDomainResolver(),
            new Net.TcpRemoteSessions(),
            new WindowsDhcp())
        {
            BestRoute = new WindowsBestRoute(metrics),
        };
    }
}
