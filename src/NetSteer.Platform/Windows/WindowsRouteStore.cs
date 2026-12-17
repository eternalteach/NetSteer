using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using NetSteer.Core.Addressing;
using NetSteer.Core.Planning;

namespace NetSteer.Platform.Windows;

/// <summary>IP Helper 경로 표(GetIpForwardTable2 / CreateIpForwardEntry2 / DeleteIpForwardEntry2).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsRouteStore : IRouteStore
{
    public IReadOnlyList<RouteItem> List()
    {
        Native.Check(Native.GetIpForwardTable2(Native.AfUnspec, out var table), "경로 표 읽기");
        try
        {
            var count = Marshal.ReadInt32(table);
            var size = Marshal.SizeOf<MibIpForwardRow2>();
            var routes = new List<RouteItem>(count);
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibIpForwardRow2>(table + 8 + (i * size));
                if (Native.ConvertInterfaceLuidToGuid(row.InterfaceLuid, out var adapterId) != 0)
                {
                    continue;
                }

                var destination = row.DestinationPrefix.ToAddress();
                var nextHop = row.NextHop.ToAddress();
                var onLink = nextHop.Equals(System.Net.IPAddress.Any) || nextHop.Equals(System.Net.IPAddress.IPv6Any);
                if (IpPrefix.TryParse($"{destination}/{row.DestinationPrefixLength}", out var prefix))
                {
                    routes.Add(new RouteItem(prefix, adapterId, onLink ? null : nextHop, (int)row.Metric, ""));
                }
            }

            return routes;
        }
        finally
        {
            Native.FreeMibTable(table);
        }
    }

    public void Add(RouteItem route)
    {
        ArgumentNullException.ThrowIfNull(route);
        var row = Row(route);
        var code = Native.CreateIpForwardEntry2(row);
        if (code != Native.ErrorObjectAlreadyExists)
        {
            Native.Check(code, $"경로 추가 {route.Destination}");
        }
    }

    public void Remove(RouteItem route)
    {
        ArgumentNullException.ThrowIfNull(route);
        var code = Native.DeleteIpForwardEntry2(Row(route));
        if (code != Native.ErrorNotFound)
        {
            Native.Check(code, $"경로 삭제 {route.Destination}");
        }
    }

    private static MibIpForwardRow2 Row(RouteItem route)
    {
        var row = default(MibIpForwardRow2);
        Native.InitializeIpForwardEntry(ref row);
        var family = route.Destination.Family;
        row.InterfaceLuid = Native.LuidOf(route.AdapterId);
        row.DestinationPrefix = SockAddrInet.From(route.Destination.Network, family);
        row.DestinationPrefixLength = (byte)route.Destination.Length;
        row.NextHop = SockAddrInet.From(route.NextHop, family);
        row.Metric = (uint)route.Metric;
        row.Protocol = Native.MibIpProtoNetMgmt;
        return row;
    }
}

/// <summary>인터페이스 메트릭(GetIpInterfaceEntry / SetIpInterfaceEntry).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsMetricStore : IMetricStore
{
    public InterfaceMetric Read(Guid adapterId, AddressFamily family)
    {
        var row = Get(adapterId, family);
        return new InterfaceMetric((int)row.Metric, row.UseAutomaticMetric != 0);
    }

    public void Pin(Guid adapterId, AddressFamily family, int metric)
    {
        var row = Get(adapterId, family);
        row.UseAutomaticMetric = 0;
        row.Metric = (uint)metric;
        Set(ref row, family, $"메트릭 고정 {adapterId} {family}");
    }

    public void RestoreAutomatic(Guid adapterId, AddressFamily family)
    {
        var row = Get(adapterId, family);
        row.UseAutomaticMetric = 1;
        row.Metric = 0;
        Set(ref row, family, $"자동 메트릭 복원 {adapterId} {family}");
    }

    private static MibIpInterfaceRow Get(Guid adapterId, AddressFamily family)
    {
        var row = default(MibIpInterfaceRow);
        Native.InitializeIpInterfaceEntry(ref row);
        row.Family = Native.FamilyOf(family);
        row.InterfaceLuid = Native.LuidOf(adapterId);
        Native.Check(Native.GetIpInterfaceEntry(ref row), $"인터페이스 읽기 {adapterId} {family}");
        return row;
    }

    private static void Set(ref MibIpInterfaceRow row, AddressFamily family, string what)
    {
        if (family == AddressFamily.InterNetwork)
        {
            // IPv4에서는 SitePrefixLength가 0이어야 SetIpInterfaceEntry가 받아 준다.
            row.SitePrefixLength = 0;
        }

        Native.Check(Native.SetIpInterfaceEntry(ref row), what);
    }
}

/// <summary>Windows가 이 주소로 보낼 때 실제로 고르는 경로(GetBestRoute2). 메트릭은 경로 메트릭 + 인터페이스 메트릭.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsBestRoute(IMetricStore metrics) : IBestRoute
{
    public BestRoute? Find(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var code = Native.GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, SockAddrInet.From(destination, destination.AddressFamily), 0, out var row, out _);
        if (code is Native.ErrorNotFound or ErrorNetworkUnreachable or ErrorHostUnreachable)
        {
            return null;
        }

        Native.Check(code, $"실제 경로 찾기 {destination}");
        Native.Check(Native.ConvertInterfaceLuidToGuid(row.InterfaceLuid, out var adapterId), "어댑터 GUID 찾기");
        var nextHop = row.NextHop.ToAddress();
        var interfaceMetric = metrics.Read(adapterId, destination.AddressFamily).Metric;
        return new BestRoute(
            adapterId,
            nextHop.Equals(IPAddress.Any) || nextHop.Equals(IPAddress.IPv6Any) ? null : nextHop,
            (int)row.Metric + interfaceMetric);
    }

    private const uint ErrorNetworkUnreachable = 1231;
    private const uint ErrorHostUnreachable = 1232;
}
